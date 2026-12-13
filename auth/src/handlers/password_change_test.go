package handlers

import (
	"context"
	"os"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// passwordChangeMock serves the one read ChangePassword makes and records the
// compare-and-swap it issues. `casErr` lets a test answer the way the
// generated mutation answers when the predicate matches nothing.
type passwordChangeMock struct {
	pb.AuthQueryClient
	pb.AuthMutationClient

	storedHash string
	reads      int // GetUserById

	casCalls  int
	lastCAS   *pb.UpdateUserPasswordIfUnchangedReq
	casErr    error
	plainCall int // UpdateUserPassword — the un-predicated write; must stay unused here

	sweeps   []*pb.RevokeOtherSessionTokensReq
	sweepErr error

	spentLinksFor string // user whose reset links SpendPasswordResetTokens spent
	spendErr      error
}

func (m *passwordChangeMock) SpendPasswordResetTokens(_ context.Context, in *pb.SpendPasswordResetTokensReq, _ ...grpc.CallOption) (*pb.SpendPasswordResetTokensResp, error) {
	m.spentLinksFor = in.GetUserId()
	if m.spendErr != nil {
		return nil, m.spendErr
	}
	return &pb.SpendPasswordResetTokensResp{}, nil
}

func (m *passwordChangeMock) RevokeOtherSessionTokens(ctx context.Context, in *pb.RevokeOtherSessionTokensReq, _ ...grpc.CallOption) (*pb.RevokeOtherSessionTokensResp, error) {
	m.sweeps = append(m.sweeps, in)
	if m.sweepErr != nil {
		return nil, m.sweepErr
	}
	return &pb.RevokeOtherSessionTokensResp{}, nil
}

func (m *passwordChangeMock) GetUserById(ctx context.Context, in *pb.GetUserByIdReq, _ ...grpc.CallOption) (*pb.GetUserByIdResp, error) {
	m.reads++
	return &pb.GetUserByIdResp{User: &pb.User{Id: in.GetUserId(), PasswordHash: m.storedHash}}, nil
}

func (m *passwordChangeMock) UpdateUserPasswordIfUnchanged(ctx context.Context, in *pb.UpdateUserPasswordIfUnchangedReq, _ ...grpc.CallOption) (*pb.UpdateUserPasswordIfUnchangedResp, error) {
	m.casCalls++
	m.lastCAS = in
	if m.casErr != nil {
		return nil, m.casErr
	}
	return &pb.UpdateUserPasswordIfUnchangedResp{UserId: in.GetUserId()}, nil
}

func (m *passwordChangeMock) UpdateUserPassword(ctx context.Context, in *pb.UpdateUserPasswordReq, _ ...grpc.CallOption) (*pb.UpdateUserPasswordResp, error) {
	m.plainCall++
	return &pb.UpdateUserPasswordResp{UserId: in.GetUserId()}, nil
}

func newPasswordChangeHandler(t *testing.T, current string) (*AuthServiceHandler, *passwordChangeMock) {
	t.Helper()
	ps := testPasswordSettings()
	hash, err := ps.Hash(current)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	m := &passwordChangeMock{storedHash: hash}
	return &AuthServiceHandler{Query: m, Mutation: m, PasswordHash: ps}, m
}

// The write must carry the hash the proof was verified AGAINST, so the
// database can refuse it if that value moved. Asserting the predicate's
// content is the point: a CAS that sends the wrong current_hash compiles,
// runs, and protects nothing — it would simply match zero rows forever, and
// the happy-path test would be the thing that noticed, at which point somebody
// "fixes" it by dropping the predicate again.
func TestChangePassword_WritesUnderTheVerifiedHash(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	stored := m.storedHash

	if _, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	}); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if m.casCalls != 1 {
		t.Fatalf("want exactly one compare-and-swap, got %d", m.casCalls)
	}
	if m.plainCall != 0 {
		t.Fatalf("the un-predicated UpdateUserPassword must not be used by a CHANGE (it serves resets), called %d time(s)", m.plainCall)
	}
	if got := m.lastCAS.GetCurrentHash(); got != stored {
		t.Fatalf("current_hash = %q, want the verified stored hash %q", got, stored)
	}
	if m.lastCAS.GetPasswordHash() == stored {
		t.Fatal("the new hash equals the old one — the write would be a no-op")
	}
	if m.lastCAS.GetUserId() != "u1" {
		t.Fatalf("user_id = %q, want the authenticated principal u1", m.lastCAS.GetUserId())
	}
}

// Somebody else changed the password between the read and the write, so the
// predicate matches nothing and the generated mutation answers NotFound. The
// caller must be refused — this is the case the CAS exists for: an attacker
// who knows the OLD password racing the owner's fresh rotation.
func TestChangePassword_RefusesWhenTheHashMovedUnderneath(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	m.casErr = status.Error(codes.NotFound, "no rows")

	_, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	})
	if err == nil {
		t.Fatal("a lost CAS must not report success — the password was NOT changed")
	}
	if c, code := detailCode(t, err); c != codes.PermissionDenied || code != CodePasswordNotConfirmed {
		t.Fatalf("want the wrong-password refusal (PermissionDenied %s), got %v", CodePasswordNotConfirmed, err)
	}
}

// A failure that is NOT the predicate missing keeps its own identity. Mapping
// every mutation error onto "wrong password" would tell somebody their password
// is wrong when the database is simply down, and would hide a real fault behind
// a message that invites them to retry forever.
func TestChangePassword_OtherWriteErrorsAreNotDisguised(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	boom := status.Error(codes.Unavailable, "db down")
	m.casErr = boom

	_, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("want Unavailable passed through, got %v", err)
	}
}

// The wrong current password is refused BEFORE anything is written. Without
// this, the tests above would all pass for a handler that verified nothing and
// leaned entirely on the database predicate — which would accept any caller who
// could guess the stored hash's own value.
func TestChangePassword_WrongCurrentPasswordWritesNothing(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")

	_, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "not-the-password",
		NewPassword:     "a-different-long-password",
	})
	// On the field, not Unauthenticated: a client answers that by signing
	// the person out of a session that is fine.
	if c, code := detailCode(t, err); c != codes.PermissionDenied || code != CodePasswordNotConfirmed {
		t.Fatalf("want the wrong-password refusal (PermissionDenied %s), got %v", CodePasswordNotConfirmed, err)
	}
	if m.casCalls != 0 || m.plainCall != 0 {
		t.Fatalf("nothing may be written when the proof fails (cas=%d plain=%d)", m.casCalls, m.plainCall)
	}
}

// A password change signs the person out everywhere ELSE: every other
// session of theirs is revoked, the one they changed it from is kept, and
// their API tokens are not touched (only sessions are named).
func TestChangePassword_EndsEveryOtherSession(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	if _, err := h.ChangePassword(ctxWithEnvelope(t, "u1", "11111111-1111-4111-8111-111111111111"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	}); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if len(m.sweeps) != 1 {
		t.Fatalf("other sessions swept %d times, want once", len(m.sweeps))
	}
	sw := m.sweeps[0]
	if sw.GetUserId() != "u1" || sw.GetKeepTokenId() != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("sweep = %+v, want u1's sessions but the caller's own", sw)
	}
}

// An API token cannot change the password, even with the right current
// password: like stepping up or minting a token, replacing the password (and
// signing the person out everywhere) is the person's session's to do. It is
// refused before the account is read, the guess budget spent or anything
// written (password_change/session-only).
func TestChangePassword_AnAPITokenCallerIsRefused(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	_, err := h.ChangePassword(sessionCallerCtx("u1", ""), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	})
	if refusalCodeOf(err) != CodeSessionRequired || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("an API-token caller: %v, want PermissionDenied / %s", err, CodeSessionRequired)
	}
	if m.casCalls != 0 || m.plainCall != 0 || len(m.sweeps) != 0 || m.spentLinksFor != "" {
		t.Errorf("an API-token caller wrote something (cas=%d plain=%d sweeps=%d spent=%q)",
			m.casCalls, m.plainCall, len(m.sweeps), m.spentLinksFor)
	}
	if m.reads != 0 {
		t.Errorf("an API-token caller had the account read (%d reads): the refusal comes first", m.reads)
	}
}

// A sign-out that fails fails the change: the person must not be told the
// password changed while the other sessions live on.
func TestChangePassword_AFailedSignOutFailsTheChange(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	m.sweepErr = status.Error(codes.Unavailable, "db down")
	_, err := h.ChangePassword(ctxWithEnvelope(t, "u1", "11111111-1111-4111-8111-111111111111"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("want the sweep's failure, got %v", err)
	}
}

// A reset link asked for before a password change would undo the change; it
// is spent in the same unit of work.
func TestChangePassword_SpendsTheAccountsResetLinks(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	if _, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	}); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if m.spentLinksFor != "u1" {
		t.Errorf("reset links not spent on a password change (spent for %q)", m.spentLinksFor)
	}
}

// A spend that fails fails the change: the person must not be told the
// password changed while a reset link could still undo it.
func TestChangePassword_AFailedSpendFailsTheChange(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	m.spendErr = status.Error(codes.Unavailable, "db down")
	_, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("want the spend's failure, got %v", err)
	}
}

// The sweep spares API tokens by naming the session realm in the statement,
// behind ?feature(api_token): the token_type column exists only with that
// feature, so an ungated filter would break every activation of
// password_change without it, and no filter at all would revoke API tokens.
func TestChangePassword_TheSweepSparesAPITokensOnlyWhereTheyExist(t *testing.T) {
	body := mutationRPCBody(t, "RevokeOtherSessionTokens")
	if !strings.Contains(body, `"AND ?feature(api_token) token_type = 1"`) {
		t.Errorf("RevokeOtherSessionTokens does not filter the session realm behind ?feature(api_token):\n%s", body)
	}
}

// A password change ends the trust of every device of the account, in the
// statement that writes the new password: whoever held the old password may
// have signed in from a device that would otherwise keep skipping the second
// factor under two_factor_scope=new_devices. Behind ?feature(devices), because
// the column exists only with that feature; ungated, every activation of
// password_change without devices would stop generating.
func TestChangePassword_RevokesDeviceTrustInTheSameStatement(t *testing.T) {
	body := mutationRPCBody(t, "UpdateUserPasswordIfUnchanged")
	if !strings.Contains(body, `"device_trust_revoked_at = NOW() "`) || strings.Contains(body, "?feature(devices)") {
		t.Errorf("UpdateUserPasswordIfUnchanged does not revoke device trust in every activation:\n%s", body)
	}
}

// mutationRPCBody returns the declaration of one AuthMutation rpc, from its
// `rpc Name(` to its closing brace, for a test that pins its statement.
func mutationRPCBody(t *testing.T, rpc string) string {
	t.Helper()
	raw, err := os.ReadFile("../../proto/mutations/auth_mutation.proto")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	i := strings.Index(src, "rpc "+rpc+"(")
	if i < 0 {
		t.Fatalf("%s not found", rpc)
	}
	end := strings.Index(src[i:], "\n  }\n")
	if end < 0 {
		t.Fatalf("%s has no closing brace", rpc)
	}
	return src[i : i+end]
}

// The new hash is derived BEFORE the transaction opens: a deliberately slow
// derivation inside it would hold the row lock the compare-and-swap takes for
// as long as the hash runs. Observed through a hash that fails (an empty
// password is refused by the hasher): a derivation inside the transaction
// would have begun one first and rolled it back.
func TestChangePassword_HashesBeforeTheTransactionOpens(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	tx := &recordingDistTx{}
	h.DistTx, h.Connection = tx, "main"

	if _, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "",
	}); err == nil {
		t.Fatal("an empty new password was accepted")
	}
	if len(tx.begun) != 0 || m.casCalls != 0 {
		t.Fatalf("a failed derivation opened a transaction (%s) or wrote (%d) — the hash ran inside it", tx.settled(), m.casCalls)
	}

	// The control: a derivation that succeeds goes on to one committed
	// transaction, so the assertion above is not met by a handler that never
	// opens one.
	if _, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	}); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if tx.settled() != "committed" || len(tx.begun) != 1 {
		t.Fatalf("the change ran in %d transaction(s), %s; want one, committed", len(tx.begun), tx.settled())
	}
}

// The current password is the whole proof: a change asks for no second-factor
// step-up, also for an account with an authenticator. The request carries no
// field for a code, and the handler reads nothing of the second factor —
// passwordChangeMock serves no two_factor query, so a read of one panics.
// Documented behaviour: a session that knows the password can rotate it.
func TestChangePassword_AsksForNoSecondFactor(t *testing.T) {
	fields := (&pb.ChangePasswordReq{}).ProtoReflect().Descriptor().Fields()
	var names []string
	for i := 0; i < fields.Len(); i++ {
		names = append(names, string(fields.Get(i).Name()))
	}
	if strings.Join(names, ",") != "current_password,new_password" {
		t.Errorf("ChangePasswordReq fields = %v, want current_password and new_password only", names)
	}

	h, _ := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	h.TwoFactorTOTP = true
	if _, err := h.ChangePassword(ctxWithEnvelope(t, "u1", "11111111-1111-4111-8111-111111111111"), &pb.ChangePasswordReq{
		CurrentPassword: "correct-horse-battery-staple",
		NewPassword:     "a-different-long-password",
	}); err != nil {
		t.Fatalf("ChangePassword with the current password alone: %v", err)
	}
}

// budgetedPasswordChange keeps the account's sign-in budget: a count per
// account, and no signed-in device of the caller's key.
type budgetedPasswordChange struct {
	*passwordChangeMock
	attempts int64
	resets   int
	// deviceThumbprints / resetThumbprints: the device each per-device
	// count and each reset was keyed on.
	deviceThumbprints, resetThumbprints []string
}

func (*budgetedPasswordChange) keepsSignInBudget() {}

func (b *budgetedPasswordChange) CountSignInAttempt(context.Context, *pb.CountSignInAttemptReq, ...grpc.CallOption) (*pb.CountSignInAttemptResp, error) {
	b.attempts++
	return &pb.CountSignInAttemptResp{Attempts: b.attempts}, nil
}

func (b *budgetedPasswordChange) CountDeviceSignInAttempt(_ context.Context, req *pb.CountDeviceSignInAttemptReq, _ ...grpc.CallOption) (*pb.CountDeviceSignInAttemptResp, error) {
	b.deviceThumbprints = append(b.deviceThumbprints, req.GetThumbprint())
	return nil, status.Error(codes.NotFound, "no rows")
}

func (b *budgetedPasswordChange) ResetSignInAttempts(_ context.Context, req *pb.ResetSignInAttemptsReq, _ ...grpc.CallOption) (*pb.ResetSignInAttemptsResp, error) {
	b.resetThumbprints = append(b.resetThumbprints, req.GetThumbprint())
	b.resets++
	b.attempts = 0
	return &pb.ResetSignInAttemptsResp{}, nil
}

// password_change/guess-budget: the current password spends the account's
// sign-in budget. Past it, even the right password is refused and nothing
// is written; a right password within it starts the budget over.
func TestChangePassword_TheCurrentPasswordSpendsTheSignInBudget(t *testing.T) {
	h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
	b := &budgetedPasswordChange{passwordChangeMock: m}
	h.Mutation = b
	h.SignInFailureBudget = 3
	change := func(current string) error {
		_, err := h.ChangePassword(sessionCallerCtx("u1", "t-session"), &pb.ChangePasswordReq{CurrentPassword: current, NewPassword: "a-different-long-password"})
		return err
	}
	for i := range 3 {
		if _, code := detailCode(t, change("guess")); code != CodePasswordNotConfirmed {
			t.Fatalf("guess %d: want %s", i+1, CodePasswordNotConfirmed)
		}
	}
	err := change("correct-horse-battery-staple")
	if c, code := detailCode(t, err); c != codes.ResourceExhausted || code != CodePasswordAttemptsSpent {
		t.Fatalf("the right password over the budget: %v, want ResourceExhausted %s", err, CodePasswordAttemptsSpent)
	}
	if m.casCalls != 0 || m.plainCall != 0 {
		t.Fatalf("a change over the budget wrote (cas=%d plain=%d)", m.casCalls, m.plainCall)
	}

	b.attempts = 0
	if err := change("correct-horse-battery-staple"); err != nil {
		t.Fatalf("the right password within the budget: %v", err)
	}
	if b.resets != 1 {
		t.Errorf("a right password reset the budget %d times, want 1", b.resets)
	}
}

// The per-device budget is keyed on the device the request comes from,
// however the gateway states it: a 0.3 gateway carries a bound request's key
// once, as the device (x-w17-device, no x-w17-dpop-jkt); an older one, and a
// mint, as x-w17-dpop-jkt. Either way the count and the reset name that key,
// never "" — every device sharing one bucket.
func TestChangePassword_TheDeviceBudgetIsKeyedOnTheRequestsKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		kv   []string
	}{
		{"device only (0.3 gateway)", []string{deviceKey, "jkt-device"}},
		{"x-w17-dpop-jkt only", []string{dpopJKTKey, "jkt-device"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, m := newPasswordChangeHandler(t, "correct-horse-battery-staple")
			b := &budgetedPasswordChange{passwordChangeMock: m}
			h.Mutation = b
			h.SignInFailureBudget = 1
			md, _ := metadata.FromIncomingContext(sessionCallerCtx("u1", "t-session"))
			md = metadata.Join(md, metadata.Pairs(tc.kv...))
			in := metadata.NewIncomingContext(context.Background(), md)
			change := func(current string) error {
				_, err := h.ChangePassword(in, &pb.ChangePasswordReq{CurrentPassword: current, NewPassword: "a-different-long-password"})
				return err
			}
			// The first guess is within the account's budget; the second is
			// past it and asks the device's count.
			_ = change("guess")
			_ = change("guess")
			if len(b.deviceThumbprints) != 1 || b.deviceThumbprints[0] != "jkt-device" {
				t.Fatalf("device counts keyed on %q, want [jkt-device]", b.deviceThumbprints)
			}
			b.attempts = 0
			if err := change("correct-horse-battery-staple"); err != nil {
				t.Fatalf("the right password within the budget: %v", err)
			}
			if len(b.resetThumbprints) != 1 || b.resetThumbprints[0] != "jkt-device" {
				t.Fatalf("budget reset keyed on %q, want [jkt-device]", b.resetThumbprints)
			}
		})
	}
}

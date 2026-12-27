package handlers

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	distxpb "github.com/wandering-compiler/sdk/go/pb/common/distx"
	"github.com/wandering-compiler/sdk/go/service/tx/distx"
	"math/big"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/wandering-compiler/plugins/auth/lib/qrsvg"
	"github.com/wandering-compiler/plugins/auth/lib/secretbox"
	"github.com/wandering-compiler/plugins/auth/lib/totp"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file implements the `two_factor` feature. It is staged into a
// bundle ONLY when the activation enables `two_factor` (plugin.yaml maps
// the feature to this file via go_files). With the feature off it is not
// staged, so the SignIn 2FA gate keeps its no-op default and the
// UserTotpSecret / MfaChallenge tables aren't emitted. Standalone (the
// plugin author's own `go test`) always compiles it.

const (
	defaultMfaCodeTTLSeconds = 300 // fallback when the env knob is unset/0
	totpSkewSteps            = 1   // accept ±1 30s window of clock drift
	mfaCodeDigits            = 6
	// maxMfaAttempts is the failed-VerifyMfa ceiling per challenge
	// (brute-force lockout). At this count the challenge is locked — even the
	// correct code is refused — so a 6-digit factor (10^6 space) can't be
	// brute-forced within the TTL.
	//
	// PER CHALLENGE is the whole of what it claims. Restarting the sign-in
	// flow yields a fresh challenge with a fresh budget, so this number
	// alone bounds nothing; the ISSUANCE cap below is the other half, and
	// neither is sufficient on its own.
	maxMfaAttempts = 5

	// defaultMaxMfaChallengesPerWindow / defaultMfaChallengeWindowSeconds
	// cap ISSUANCE: at most 10 challenges per 15 minutes per user, so the
	// guesses an attacker holding the password can buy are bounded at
	// 10 × maxMfaAttempts per window rather than being unbounded in time.
	//
	// Sized for a human, not for the attacker: ten sign-ins in a quarter
	// hour is already an unusual session, and the two knobs exist for a
	// deployment that finds otherwise.
	defaultMaxMfaChallengesPerWindow = 10
	defaultMfaChallengeWindowSeconds = 900
)

// scopeNewDevices is the two_factor_scope value that challenges only an
// untrusted (account, device) pair. Device identity is base tier, so it works
// in every activation.
const scopeNewDevices = "new_devices"

// scopeAllLogins challenges every sign-in the policy applies to (the default).
const scopeAllLogins = "all_logins"

// scopeOff is the two_factor_scope value that challenges NO sign-in — for a
// development stack whose scripts sign in with a password, under the same
// rule the SDK applies to its other development allowances: honoured only
// with W17_ENV=dev. Anywhere else the boot refuses it (checkTwoFactorScope),
// and a handler built without that check challenges anyway (twoFactorOff).
const scopeOff = "off"

// The two_factor_policy values: who is challenged at all.
const (
	// policyRequired challenges every account (the default): one without a
	// confirmed authenticator gets its code through MfaChallengeRequested.
	policyRequired = "required"
	// policyEnrol challenges every account too, and one without a confirmed
	// authenticator sets one up at sign-in instead of getting a code: the
	// policy of a project with no SMS/e-mail channel. Needs the built-in
	// authenticator (two_factor_totp).
	policyEnrol = "enrol"
	// policyOptional challenges an account that confirmed an authenticator;
	// the others sign in with the password.
	policyOptional = "optional"
	// policyDisabled challenges nobody and refuses enrolment.
	policyDisabled = "disabled"
)

// validTwoFactorPolicy reports whether p is one of the four.
func validTwoFactorPolicy(p string) bool {
	return p == policyRequired || p == policyEnrol || p == policyOptional || p == policyDisabled
}

// defaultTwoFactorPolicy is the activation's two_factor_policy; empty is
// required, today's behaviour for every activation that predates the knob.
func (h *AuthServiceHandler) defaultTwoFactorPolicy() string {
	if h.TwoFactorPolicy == "" {
		return policyRequired
	}
	return h.TwoFactorPolicy
}

// checkTwoFactorPolicy refuses a two_factor_policy that is none of the four:
// a typo must not quietly mean "required" — or anything else. enrol without
// the built-in authenticator has nothing to enrol in.
func checkTwoFactorPolicy(h *AuthServiceHandler) error {
	if h.TwoFactorPolicy != "" && !validTwoFactorPolicy(h.TwoFactorPolicy) {
		return fmt.Errorf("two_factor_policy = %q is not one of required, enrol, optional, disabled", h.TwoFactorPolicy)
	}
	if h.TwoFactorPolicy == policyEnrol {
		if enrolmentChallenge == nil {
			return fmt.Errorf("two_factor_policy = enrol is the two_factor_enrolment feature's, which this activation does not enable — enable it, or set two_factor_policy = required for codes by message")
		}
		if !h.TwoFactorTOTP {
			return fmt.Errorf("two_factor_policy = enrol sets up the built-in authenticator at sign-in, and two_factor_totp = false switches it off — set two_factor_totp = true, or two_factor_policy = required for codes by message")
		}
	}
	return nil
}

// enrolOffered reports whether enrol can hold here: the two_factor_enrolment
// feature staged and the built-in authenticator on.
func (h *AuthServiceHandler) enrolOffered() bool {
	return enrolmentChallenge != nil && h.TwoFactorTOTP
}

// The two_factor_enrolment seams (mfa_enrolment.go), nil where the feature is
// off. enrolmentChallenge answers the sign-in of an account without an
// authenticator under enrol; confirmEnrolment is VerifyMfa's check of such a
// challenge, inside its transaction, and answer adds what the response gets.
var (
	enrolmentChallenge func(ctx context.Context, h *AuthServiceHandler, user *pb.User, thumbprint string, public bool) (*pb.SignInResp, error)
	confirmEnrolment   func(txCtx context.Context, h *AuthServiceHandler, userID, code, thumbprint string) (ok bool, answer func(*pb.VerifyMfaResp), err error)
)

// twoFactorPolicyOf is the policy that applies to userID on this request:
// the activation's default, and with org_two_factor_policy the policy of the
// organization the request is for (org_two_factor_policy.go). enrol says
// which request: a sign-in (the organization it arrives for) or an
// enrolment (the organization the caller acts in).
var twoFactorPolicyOf = func(ctx context.Context, h *AuthServiceHandler, userID string, enrol bool) (string, error) {
	return h.defaultTwoFactorPolicy(), nil
}

// twoFactorOff reports whether this sign-in is spared the challenge: scope
// off, in a development environment only.
func (h *AuthServiceHandler) twoFactorOff() bool {
	return h.TwoFactorScope == scopeOff && os.Getenv(envEnvironment) == devEnvironment
}

// checkTwoFactorScope refuses two_factor_scope=off outside W17_ENV=dev: a
// production console that read it would sign everyone in on one factor.
func checkTwoFactorScope(h *AuthServiceHandler) error {
	switch h.TwoFactorScope {
	case "", scopeAllLogins, scopeNewDevices, scopeOff:
	default:
		// A typo silently meant all_logins.
		return fmt.Errorf("two_factor_scope = %q is not one of all_logins, new_devices, off", h.TwoFactorScope)
	}
	if h.TwoFactorScope == scopeOff && os.Getenv(envEnvironment) != devEnvironment {
		return fmt.Errorf("two_factor_scope = off is honoured only with %s=%s (a development stack); this environment is %q — set all_logins or new_devices", envEnvironment, devEnvironment, os.Getenv(envEnvironment))
	}
	return nil
}

var errMfaChallengeInvalid = errors.New("mfa challenge invalid/expired/consumed")

// errMfaAttemptsSpent: the challenge's attempt budget is spent. The same
// opaque refusal on the wire as errMfaChallengeInvalid; its own cause only so
// the sign-in history can tell a locked challenge from a wrong code.
var errMfaAttemptsSpent = errors.New("mfa challenge attempts spent")

// errMfaChallengeOtherDevice: VerifyMfa signed by another key than the
// SignIn that raised the challenge. Opaque on the wire, like every refusal.
var errMfaChallengeOtherDevice = errors.New("mfa challenge raised for another device key")

// errMfaChallengeBudget refuses a new challenge once the issuance cap is
// spent. It is a wireError — a DELIBERATE, non-opaque answer — because it is
// only reachable AFTER the password verified, so saying what happened tells
// an attacker nothing the credential did not already buy. The opaque
// "invalid credentials" here would be a lie: it sends a user whose password
// is fine to go reset it.
var errMfaChallengeBudget = &wireError{
	code: codes.ResourceExhausted,
	msg:  "too many verification codes requested for this account — wait a few minutes and sign in again",
}

// init wires the two_factor sign-in gate on package load, and this feature's
// share of an erasure.
func init() {
	secretDeliveryFeatures = append(secretDeliveryFeatures, "two_factor")
	signInMfaGate = mfaSignInGate
	configChecks = append(configChecks, checkTwoFactorScope, checkTwoFactorPolicy)
	erasers = append(erasers, eraseTwoFactorData)
	signInOutcomeRules = append(signInOutcomeRules,
		outcomeRule{errMfaChallengeInvalid, pb.SignInOutcome_SIGN_IN_OUTCOME_WRONG_CODE},
		outcomeRule{errMfaAttemptsSpent, pb.SignInOutcome_SIGN_IN_OUTCOME_TOO_MANY_ATTEMPTS},
		outcomeRule{errMfaChallengeOtherDevice, pb.SignInOutcome_SIGN_IN_OUTCOME_OTHER_DEVICE},
		outcomeRule{errMfaChallengeBudget, pb.SignInOutcome_SIGN_IN_OUTCOME_RATE_LIMITED},
	)
}

// eraseTwoFactorData is two_factor's eraser: the authenticator's seed is
// cleared, unused recovery codes spent and pending challenges consumed
// (EraseTwoFactorData). The rows stay.
func eraseTwoFactorData(ctx context.Context, h *AuthServiceHandler, userID, _, _ string) error {
	_, err := h.Mutation.EraseTwoFactorData(ctx, &pb.EraseTwoFactorDataReq{UserId: userID})
	return err
}

// enrolmentAllowed refuses an enrolment this deployment does not offer.
//
// two_factor_totp=false means the built-in authenticator is OFF: VerifyMfa
// ignores a stored secret and mails a code instead. Enrolling anyway stored
// an authenticator nothing would ever ask for, so a person believed it
// protected them. A configuration the caller can be told about.
//
// No key check any more: the seed is a CRYPTED_SECRET column, and a bundle
// with one refuses to BOOT without its keyring (W17_FIELD_KEYS), so a
// running handler always has it.
//
// Nor under a disabled policy: nobody is asked for the factor there, so an
// authenticator would protect nothing while the person believed it did.
func (h *AuthServiceHandler) enrolmentAllowed(ctx context.Context, userID string) error {
	if !h.TwoFactorTOTP {
		return refusal(ctx, codes.FailedPrecondition, "two_factor: the built-in authenticator is off (two_factor_totp=false)",
			CodeTotpUnavailable, "", MsgTotpUnavailable, nil)
	}
	policy, err := twoFactorPolicyOf(ctx, h, userID, true)
	if err != nil {
		return err
	}
	if policy == policyDisabled {
		return refusal(ctx, codes.FailedPrecondition, "two_factor: the second factor is disabled for this account (two_factor_policy)",
			CodeTwoFactorDisabled, "", MsgTwoFactorDisabled, nil)
	}
	return nil
}

// seedOf is the plaintext TOTP seed of an enrolment row.
//
// `seed` is a CRYPTED_SECRET and arrives decrypted. A row enrolled by rc.19 or
// earlier has only `secret`, the blob lib/secretbox sealed under
// two_factor_secret_key: it is opened with that key and MOVED into `seed`, so
// each such row needs the old key exactly once. A failed move is not a failed
// verification — the seed is right either way, and the next read moves it.
func (h *AuthServiceHandler) seedOf(ctx context.Context, row *pb.UserTotpSecret) (string, error) {
	if row.GetSeed() != "" {
		return row.GetSeed(), nil
	}
	if row.GetSecret() == "" {
		return "", fmt.Errorf("two_factor: enrolment of user %s holds no seed", row.GetUserId())
	}
	cipher, err := secretbox.NewFromBase64(h.TwoFactorSecretKey)
	if err != nil {
		// Not a 500: the authenticator predates the field keyring and the key
		// it was sealed with is gone; the caller can be told it cannot be
		// checked here.
		return "", refusal(ctx, codes.FailedPrecondition,
			"two_factor: this authenticator was enrolled under two_factor_secret_key, which is not usable: "+err.Error(),
			CodeTotpUnavailable, "", MsgTotpUnavailable, nil)
	}
	plain, err := cipher.Open(row.GetSecret())
	if err != nil {
		return "", err
	}
	_, _ = h.Mutation.MoveTotpSeed(ctx, &pb.MoveTotpSeedReq{Id: row.GetId(), UserId: row.GetUserId(), Seed: plain})
	return plain, nil
}

func (h *AuthServiceHandler) mfaTTL() time.Duration {
	if h.MfaCodeTTLSeconds > 0 {
		return time.Duration(h.MfaCodeTTLSeconds) * time.Second
	}
	return defaultMfaCodeTTLSeconds * time.Second
}

// totpEnrolled reports whether the user has a CONFIRMED authenticator and
// returns the enrolment row (seedOf reads its seed). A missing row →
// (false, nil); an unconfirmed one → (false, row).
// A query error is RETURNED rather than folded into `false`. "No enrolment row"
// and "the enrolment store did not answer" are opposite facts about a second
// factor, and collapsing them let a read failure downgrade every caller: the
// sign-in gate skipped the challenge, VerifyMfa fell to the weaker code path,
// and GetMfaStatus told the user they had no authenticator. The
// call sites now refuse instead, which is the direction a factor may fail in.
//
// NotFound stays a value, not an error: it is the genuine "not enrolled".
func (h *AuthServiceHandler) totpEnrolled(ctx context.Context, userID string) (bool, *pb.UserTotpSecret, error) {
	resp, err := h.Query.GetTotpSecret(ctx, &pb.GetTotpSecretReq{UserId: userID})
	if err != nil {
		if notFoundOK(err) == nil {
			return false, nil, nil
		}
		return false, nil, err
	}
	s := totpSecretOf(resp)
	if s == nil {
		return false, nil, nil
	}
	return s.GetConfirmedAt() != nil, s, nil
}

// totpSecretOf reassembles the stored authenticator from GetTotpSecret: the
// row's columns and the seed, which is decrypted beside the row rather than
// inside it (a CRYPTED_SECRET is read as a top-level column). nil when there
// is no row.
func totpSecretOf(resp *pb.GetTotpSecretResp) *pb.UserTotpSecret {
	r := resp.GetSecret()
	if r == nil {
		return nil
	}
	return &pb.UserTotpSecret{
		Id:                r.GetId(),
		UserId:            r.GetUserId(),
		Secret:            r.GetSecret(),
		ConfirmedAt:       r.GetConfirmedAt(),
		CreatedAt:         r.GetCreatedAt(),
		Seed:              resp.GetSeed(),
		LastStep:          r.GetLastStep(),
		StepupAttempts:    r.GetStepupAttempts(),
		StepupLockedUntil: r.GetStepupLockedUntil(),
		RevokedAt:         r.GetRevokedAt(),
		EndedKey:          r.GetEndedKey(),
	}
}

// mfaChallengeWindow / maxMfaChallengesPerWindow read the ISSUANCE cap
// knobs. <= 0 falls back to the default, matching mfaTTL — a security cap
// that switches itself off when someone writes 0 is not a knob worth having.
func (h *AuthServiceHandler) mfaChallengeWindow() time.Duration {
	if h.MfaChallengeWindowSeconds > 0 {
		return time.Duration(h.MfaChallengeWindowSeconds) * time.Second
	}
	return defaultMfaChallengeWindowSeconds * time.Second
}

func (h *AuthServiceHandler) maxMfaChallengesPerWindow() int64 {
	if h.MaxMfaChallengesPerWindow > 0 {
		return int64(h.MaxMfaChallengesPerWindow)
	}
	return defaultMaxMfaChallengesPerWindow
}

// enforceMfaChallengeBudget caps how many challenges a user can be ISSUED
// within the window.
//
// The attempts counter on MfaChallenge is a per-CHALLENGE budget, and it was
// read as if it bounded guessing. It does not: a new challenge is a new row
// with attempts = 0, so an attacker who already holds the password buys five
// more guesses per sign-in, for as long as they care to sign in. Five of a
// six-digit space is a real bound; five-times-unbounded is none.
//
// The threat model this closes is exactly the one the second factor exists
// for — an attacker WITH the password and without the delivery channel. The
// practical brake today is that every challenge sends a message, so a run at
// the space is 200k e-mails; that brake belongs to the mail provider, not to
// us, and a project delivering codes through its own channel (the shape
// MfaChallengeRequested deliberately invites) may have no brake at all.
//
// A read failure REFUSES. The alternative is to issue on a failed count,
// which is the same as having no cap during an outage.
//
// Called ONLY from issueMfaChallenge, inside the transaction that holds the
// user row lock. Counting outside that lock reads a number that another
// request is already making wrong — the count and the insert it
// gates have to be one serialised section or the cap is decorative.
func (h *AuthServiceHandler) enforceMfaChallengeBudget(ctx context.Context, userID string) error {
	since := timestamppb.New(time.Now().Add(-h.mfaChallengeWindow()))
	resp, err := h.Query.CountRecentMfaChallenges(ctx, &pb.CountRecentMfaChallengesReq{
		UserId: userID,
		Since:  since,
	})
	if err != nil {
		return err
	}
	if resp.GetCount() >= h.maxMfaChallengesPerWindow() {
		return errMfaChallengeBudget
	}
	return nil
}

// issueMfaChallenge retires the user's pending challenges and mints the new
// one IN ONE TRANSACTION, because the two halves are a REPLACEMENT and not
// two independent writes — the same reasoning as replaceTotpSecret. Split,
// a failure of the insert leaves a user whose working code was just retired
// by an operation that was supposed to hand them a new one.
//
// Superseding is what makes "one live code per user" true. Without it, N
// sign-ins leave N codes alive at once, each with its own five guesses, and
// the user who clicks "sign in" five times holds five valid codes.
//
// The transaction has a second effect worth keeping: CreateMfaChallenge
// carries the MfaChallengeRequested emit, and a generated emitter defers
// until COMMIT when a transaction is in scope (txregistry.DeferUntilCommit).
// So the delivery channel is handed a code only once the row it belongs to is
// durable. Unwrap this and the message goes out on the insert, which is a code
// a user can be sent for a challenge that was rolled back.
//
// create inserts a challenge other than req's CreateMfaChallenge, inside the
// transaction — an enrolment's (mfa_enrolment.go); nil is CreateMfaChallenge.
func (h *AuthServiceHandler) issueMfaChallenge(ctx context.Context, req *pb.CreateMfaChallengeReq, create func(txCtx context.Context) (*pb.CreateMfaChallengeResp, error)) (*pb.CreateMfaChallengeResp, error) {
	userID := req.GetUserId()
	var tx *distx.TxHandle
	txCtx := ctx
	var err error
	if h.DistTx != nil {
		if tx, txCtx, err = distx.Begin(ctx, h.DistTx, &distxpb.BeginRequest{ConnectionName: h.Connection}); err != nil {
			return nil, err
		}
	}
	fail := func(err error) (*pb.CreateMfaChallengeResp, error) {
		if tx != nil {
			_ = tx.Rollback(ctx)
		}
		return nil, err
	}
	// Serialise issuance for THIS user, then decide. A cap that counts
	// outside any transaction and decides on the answer bounds nothing
	// against anything concurrent: twenty sign-ins at once against a limit of
	// ten all read zero before any of them commits, and all twenty get a
	// challenge.
	//
	// The lock is on the USER row, not on the challenges being counted —
	// there may be none yet, and a row that does not exist cannot be locked,
	// which is precisely that case.
	if _, err := h.Query.LockUserForIssuance(txCtx, &pb.LockUserForIssuanceReq{
		UserId: userID,
	}); err != nil {
		return fail(err)
	}
	// INSIDE the lock, and only here: a second copy of this check outside it
	// would pass on its own and hide that this one is the load-bearing one.
	if err := h.enforceMfaChallengeBudget(txCtx, userID); err != nil {
		return fail(err)
	}
	if _, err := h.Mutation.SupersedePendingMfaChallenges(txCtx, &pb.SupersedePendingMfaChallengesReq{
		UserId: userID,
	}); err != nil {
		return fail(err)
	}
	var created *pb.CreateMfaChallengeResp
	if create != nil {
		created, err = create(txCtx)
	} else {
		created, err = h.Mutation.CreateMfaChallenge(txCtx, req)
	}
	if err != nil {
		return fail(err)
	}
	if tx != nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
	}
	return created, nil
}

// mfaSignInGate is the two_factor SignIn seam. It decides whether a
// challenge fires (scope), creates the MfaChallenge (which emits
// MfaChallengeRequested — an enrolment's sends nothing), and returns the
// mfa_required response so SignIn
// stops short of issuing a token. The challenge records the sign-in's key and
// its public-computer choice, which VerifyMfa honours.
func mfaSignInGate(ctx context.Context, h *AuthServiceHandler, user *pb.User, thumbprint string, deviceTrusted, public bool) (*pb.SignInResp, bool, error) {
	// new_devices: only challenge an untrusted device. all_logins (default):
	// every sign-in challenges. off: none, on a development stack only.
	if h.TwoFactorScope == scopeNewDevices && deviceTrusted {
		return nil, false, nil
	}
	if h.twoFactorOff() {
		return nil, false, nil
	}

	enrolled, _, err := h.totpEnrolled(ctx, user.GetId())
	if err != nil {
		// Refuse the sign-in rather than issue a token with one factor
		// because the enrolment store was unreachable.
		return nil, false, err
	}
	// Who is challenged at all (two_factor_policy): disabled — nobody;
	// optional — an account with a confirmed authenticator, so 2FA can be
	// offered on a running product where nobody has enrolled yet; required —
	// everyone, an account without one getting its code by message; enrol —
	// everyone, an account without one setting it up now. A policy that
	// cannot be read refuses the sign-in, as the enrolment store does.
	policy, err := twoFactorPolicyOf(ctx, h, user.GetId(), false)
	if err != nil {
		return nil, false, err
	}
	switch {
	case policy == policyDisabled:
		return nil, false, nil
	case policy == policyOptional && !(enrolled && h.TwoFactorTOTP):
		return nil, false, nil
	case policy == policyEnrol && !enrolled && h.enrolOffered():
		// No code to send: the challenge is completed by the authenticator
		// set up on it. An organization's enrol where it cannot hold (the
		// authenticator or the feature switched off after the policy was set)
		// falls to the code below, as required does.
		resp, err := enrolmentChallenge(ctx, h, user, thumbprint, public)
		if err != nil {
			return nil, false, err
		}
		return resp, true, nil
	}

	// Code path: a confirmed authenticator with the built-in verifier on
	// needs no stored code (verified against the secret). Otherwise the
	// plugin generates a numeric code, stores its hash, and ships the
	// plaintext in the event for a hand-written delivery channel.
	var codeHash, code string
	if !(enrolled && h.TwoFactorTOTP) {
		c, err := generateNumericCode(mfaCodeDigits)
		if err != nil {
			return nil, false, err
		}
		hash, err := h.PasswordHash.Hash(c)
		if err != nil {
			return nil, false, err
		}
		code, codeHash = c, hash
	}

	expiresAt := timestamppb.New(time.Now().Add(h.mfaTTL()))
	clear, sealed, err := h.deliver(code)
	if err != nil {
		return nil, false, err
	}
	created, err := h.issueMfaChallenge(ctx, &pb.CreateMfaChallengeReq{
		UserId:         user.GetId(),
		CodeHash:       codeHash,
		TotpEnrolled:   enrolled,
		Email:          user.GetEmail(),
		Code:           clear,
		SealedCode:     sealed,
		ExpiresAt:      expiresAt,
		Thumbprint:     thumbprint,
		PublicComputer: public,
	}, nil)
	if err != nil {
		return nil, false, err
	}
	return &pb.SignInResp{
		MfaRequired: true,
		ChallengeId: created.GetChallenge().GetId(),
	}, true, nil
}

// EnrollTotp generates a fresh authenticator secret for the caller,
// stores it (unconfirmed; CRYPTED_SECRET, so encrypted at rest), and returns
// the secret, the otpauth URI and that URI as a QR code (SVG). Re-enrolling
// replaces any prior secret (delete-then-create) so a user can move
// authenticators — and when the prior one is CONFIRMED, only with a current
// code from it or a recovery code (stepUp), because replacing it is switching
// the second factor off until the new one is confirmed.
func (h *AuthServiceHandler) EnrollTotp(ctx context.Context, req *pb.EnrollTotpReq) (*pb.EnrollTotpResp, error) {
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	// The secret IS the account's second factor. An API token that could
	// enroll one would hand it to whoever holds the token, and lock the person
	// out of their own sign-in.
	if err := requireSessionCaller(ctx); err != nil {
		return nil, err
	}
	if err := h.enrolmentAllowed(ctx, userID); err != nil {
		return nil, err
	}
	// Same reasoning as DisableTotp's step-up: without this, the code DisableTotp
	// demands was one EnrollTotp call away from irrelevant.
	enrolled, row, err := h.totpEnrolled(ctx, userID)
	if err != nil {
		return nil, err
	}
	if enrolled {
		if err := h.stepUp(ctx, userID, row, req.GetCode()); err != nil {
			return nil, err
		}
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		return nil, err
	}
	// Replace any existing secret so re-enrollment is idempotent (the unique
	// user_id index would otherwise reject a second CreateTotpSecret). First
	// enrollment has nothing to delete → tolerate NotFound.
	//
	// IN ONE TRANSACTION, because the two halves are a replacement and not
	// two independent writes. Run apart, a failure of the create leaves the
	// user with NO second factor: their working authenticator was already
	// deleted, and they are locked out of the thing that was protecting them
	// — by an operation whose entire purpose was to move it to a new phone.
	// Same distx shape AcceptOrgInvite uses.
	if err := h.inTx(ctx, func(txCtx context.Context) error {
		return h.replaceTotpSecret(txCtx, userID, secret)
	}); err != nil {
		return nil, err
	}

	return h.enrolmentOf(ctx, userID, secret)
}

// enrolmentOf is what an enrolment answers: the secret, its otpauth URI
// (labelled with the issuer and the account's address) and that URI as a
// QR code.
func (h *AuthServiceHandler) enrolmentOf(ctx context.Context, userID, secret string) (*pb.EnrollTotpResp, error) {
	account := userID
	if u, err := h.Query.GetUserById(ctx, &pb.GetUserByIdReq{UserId: userID}); err == nil && u.GetUser().GetEmail() != "" {
		account = u.GetUser().GetEmail()
	}
	uri := totp.ProvisioningURI(secret, h.totpIssuer(ctx), account)
	svg, err := qrsvg.SVG(uri)
	if err != nil {
		return nil, err
	}
	return &pb.EnrollTotpResp{Secret: secret, OtpauthUri: uri, QrSvg: svg}, nil
}

// ConfirmTotp verifies the first code against the pending secret and, on
// success, marks the authenticator confirmed (now it satisfies sign-in
// challenges).
func (h *AuthServiceHandler) ConfirmTotp(ctx context.Context, req *pb.ConfirmTotpReq) (*pb.ConfirmTotpResp, error) {
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	if err := h.enrolmentAllowed(ctx, userID); err != nil {
		return nil, err
	}
	resp, err := h.Query.GetTotpSecret(ctx, &pb.GetTotpSecretReq{UserId: userID})
	secret := totpSecretOf(resp)
	if err != nil || secret == nil {
		// An outage is said as one; no pending authenticator answers as a
		// refused code, the same as a wrong one.
		if err != nil && operationalCode(err) != codes.OK {
			return nil, Unauthenticated(err)
		}
		return nil, UnauthenticatedMfaCode(errMfaChallengeInvalid)
	}
	// Confirming is for a PENDING authenticator. Re-confirming a confirmed one
	// used to be a harmless no-op; now it would mint a new set of recovery
	// codes for whoever holds the session, on any code that verifies, with no
	// step-up budget — GenerateRecoveryCodes is that operation, behind one.
	if secret.GetConfirmedAt() != nil {
		return nil, refusal(ctx, codes.FailedPrecondition, "two_factor: the authenticator is already confirmed",
			CodeTotpAlreadyConfirmed, "", MsgTotpAlreadyConfirmed, nil)
	}
	plain, err := h.seedOf(ctx, secret)
	if err != nil {
		return nil, err
	}
	ok, err := h.acceptTotp(ctx, secret, plain, req.GetCode())
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, UnauthenticatedMfaCode(errMfaChallengeInvalid)
	}
	// Confirmed and given its recovery codes together: an authenticator that
	// protects the account with no way back from a lost phone is one support
	// ticket away from an account takeover by social engineering.
	var codes []string
	if err := h.inTx(ctx, func(txCtx context.Context) error {
		if _, err := h.Mutation.ConfirmTotpSecret(txCtx, &pb.ConfirmTotpSecretReq{UserId: userID, Thumbprint: requestThumbprint(ctx)}); err != nil {
			return err
		}
		var err error
		codes, err = h.replaceRecoveryCodes(txCtx, userID)
		return err
	}); err != nil {
		return nil, err
	}
	return &pb.ConfirmTotpResp{RecoveryCodes: codes}, nil
}

// DisableTotp ends the caller's authenticator and its recovery codes. Nothing
// is deleted: the authenticator is revoked (revoked_at, its seed cleared) and
// the unused codes revoked, and the rows stay.
// A CONFIRMED authenticator is re-verified against a live TOTP code — or a
// recovery code — first (stepUp) so a hijacked session
// can't permanently disable the victim's 2FA — a transient compromise
// then can't weaken the account. A missing or still-pending
// (unconfirmed) enrollment provides no active protection, so it's
// cancelled without a code (a user who lost the device mid-setup must
// still be able to back out).
func (h *AuthServiceHandler) DisableTotp(ctx context.Context, req *pb.DisableTotpReq) (*pb.DisableTotpResp, error) {
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	// `err == nil && …` made the whole condition false on a read failure, so
	// the TOTP check was SKIPPED and the delete ran anyway: a signed-in
	// session could drop a confirmed second factor without presenting a code,
	// for as long as the read was failing. Going through
	// totpEnrolled keeps that impossible — the error is now a refusal.
	enrolled, row, err := h.totpEnrolled(ctx, userID)
	if err != nil {
		return nil, err
	}
	if enrolled {
		if err := h.stepUp(ctx, userID, row, req.GetCode()); err != nil {
			return nil, err
		}
	}
	// The recovery codes go with the authenticator they stand in for: kept,
	// they would be a second factor nothing asks for — until the next
	// enrolment, when they would quietly work again.
	if err := h.inTx(ctx, func(txCtx context.Context) error {
		if _, err := h.Mutation.RevokeTotpSecret(txCtx, &pb.RevokeTotpSecretReq{UserId: userID, Thumbprint: requestThumbprint(ctx)}); notFoundOK(err) != nil {
			return err
		}
		_, err := h.Mutation.RevokeRecoveryCodes(txCtx, &pb.RevokeRecoveryCodesReq{UserId: userID})
		return notFoundOK(err)
	}); err != nil {
		return nil, err
	}
	return &pb.DisableTotpResp{}, nil
}

// replaceTotpSecret is the revoke-then-create pair, kept together so a caller
// can run it inside one transaction. Extracted rather than inlined because the
// pairing IS the fix: separated again, the rollback has nothing to roll back.
// The old authenticator stays as a revoked row (its seed cleared).
func (h *AuthServiceHandler) replaceTotpSecret(txCtx context.Context, userID, seed string) error {
	if _, err := h.Mutation.RevokeTotpSecret(txCtx, &pb.RevokeTotpSecretReq{UserId: userID, Thumbprint: requestThumbprint(txCtx)}); notFoundOK(err) != nil {
		return err
	}
	if _, err := h.Mutation.CreateTotpSecret(txCtx, &pb.CreateTotpSecretReq{UserId: userID, Seed: seed, Thumbprint: requestThumbprint(txCtx)}); err != nil {
		return err
	}
	return nil
}

// GetMfaStatus reports whether the caller has a confirmed authenticator.
func (h *AuthServiceHandler) GetMfaStatus(ctx context.Context, req *pb.GetMfaStatusReq) (_ *pb.GetMfaStatusResp, err error) {
	defer markReplaySafe(&err)
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	enrolled, _, err := h.totpEnrolled(ctx, userID)
	if err != nil {
		// "You have no authenticator" is a claim, and a failed read does
		// not support it — a user who acts on it disables what they have.
		return nil, err
	}
	out := &pb.GetMfaStatusResp{TotpEnrolled: enrolled}
	if enrolled {
		n, err := h.Query.CountRecoveryCodes(ctx, &pb.CountRecoveryCodesReq{UserId: userID})
		if err != nil {
			return nil, err
		}
		out.RecoveryCodesRemaining = n.GetCount()
	}
	return out, nil
}

// VerifyMfa completes a two-step sign-in: load the pending challenge,
// dual-path verify (confirmed TOTP → check the secret; else → check the
// event-flow code hash), consume it single-use, then issue the session bound
// to — and trusting — the device. The request must be signed by the key the
// challenged SignIn was signed with. Every failure is the same opaque
// Unauthenticated (anti-enumeration).
//
// Every attempt appends one SignInEvent (method MFA), the refusals too; the
// success row is written with the session.
func (h *AuthServiceHandler) VerifyMfa(ctx context.Context, req *pb.VerifyMfaReq) (_ *pb.VerifyMfaResp, err error) {
	attempt := beginSignIn(ctx, pb.SignInMethod_SIGN_IN_METHOD_MFA)
	defer func() { h.endSignIn(ctx, attempt, err) }()

	// The device key first, before an attempt is claimed: a client that
	// cannot sign must not spend the challenge's budget on a session it could
	// never be given.
	thumbprint, err := mintThumbprint(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := h.Query.GetMfaChallenge(ctx, &pb.GetMfaChallengeReq{ChallengeId: req.GetChallengeId()})
	if err != nil || resp.GetChallenge() == nil {
		// An unknown challenge is refused opaquely; an outage is said as one
		// (Unavailable), so the person retries instead of retyping.
		if err != nil && status.Code(err) != codes.NotFound {
			attempt.outcome = pb.SignInOutcome_SIGN_IN_OUTCOME_ERROR
		}
		if operationalCode(err) != codes.OK {
			return nil, Unauthenticated(err)
		}
		return nil, UnauthenticatedMfaCode(errMfaChallengeInvalid)
	}
	ch := resp.GetChallenge()
	attempt.userID = ch.GetUserId()
	// The sign-in this completes chose public-computer or not; the request
	// cannot change it.
	attempt.publicComputer = ch.GetPublicComputer()
	if ch.GetConsumedAt() != nil {
		return nil, UnauthenticatedMfaCode(errMfaChallengeInvalid)
	}
	// No creation time is no proof of age: refused, not waved through. The
	// expiry used to apply only when the time was there, so a challenge read
	// without it never expired.
	if created := ch.GetCreatedAt(); created == nil || time.Now().After(created.AsTime().Add(h.mfaTTL())) {
		return nil, UnauthenticatedMfaCode(errMfaChallengeInvalid)
	}
	// Brute-force lockout. The budget is CLAIMED before the
	// code is checked, and the claim is the same statement that counts it.
	//
	// It used to read `ch.GetAttempts()` — the value loaded at the top of
	// this function — and increment afterwards, in a separate rpc, only on a
	// miss. Sequentially that holds. Concurrently it does not: N requests
	// arriving together all read the same count, all pass the check, and all
	// get a guess. The cap was five per challenge and a caller who could open
	// connections in parallel had as many as they liked, which is the one
	// property a lockout exists to deny. The comment here claimed "the cap
	// holds across separate VerifyMfa requests within the TTL" — true of
	// separate requests, and that was the word doing the work.
	//
	// `UPDATE … SET attempts = attempts + 1 … RETURNING attempts` serialises
	// them: concurrent callers get 1, 2, 3 … and each decides on its own
	// number. Nothing is read and acted on later.
	att, attErr := h.Mutation.RecordMfaAttempt(ctx, &pb.RecordMfaAttemptReq{ChallengeId: req.GetChallengeId()})
	if attErr != nil {
		// Fail CLOSED. An attempt we cannot account for must not be granted —
		// otherwise the store being unreachable is itself the bypass. This is
		// a change in direction: the increment used to sit on the failure path
		// where its error could be discarded harmlessly.
		if status.Code(attErr) != codes.NotFound {
			attempt.outcome = pb.SignInOutcome_SIGN_IN_OUTCOME_ERROR
		}
		// An outage is still refused, but said as one (Unavailable): the
		// code was not wrong, and the person should retry, not retype.
		if operationalCode(attErr) != codes.OK {
			return nil, Unauthenticated(attErr)
		}
		return nil, UnauthenticatedMfaCode(errMfaChallengeInvalid)
	}
	// Zero is unambiguous HERE, and only here: a matched row always comes
	// back with attempts+1, which is at least 1. So zero means the UPDATE
	// matched nothing — the challenge was consumed by a concurrent request,
	// or is gone. (Everywhere else in this codebase a proto3 zero is the same
	// answer as an absent field; this statement is what makes it a sentinel.)
	if att.GetAttempts() == 0 {
		return nil, UnauthenticatedMfaCode(errMfaChallengeInvalid)
	}
	if att.GetAttempts() > maxMfaAttempts {
		return nil, UnauthenticatedMfaCode(errMfaAttemptsSpent)
	}
	// Only the key that passed the password completes its sign-in. Checked
	// after the attempt is claimed, so a probe with another key spends the
	// challenge's budget like a wrong code; the challenge is not consumed
	// (consuming it records the factor as verified).
	if !sameKey(ch.GetThumbprint(), thumbprint) {
		return nil, UnauthenticatedMfaCode(errMfaChallengeOtherDevice)
	}
	userID := ch.GetUserId()

	// The code, the account and the consume are ONE transaction. Separately,
	// a recovery code was spent before the consume, so a concurrent request
	// that consumed the challenge first burned it and got no session; and the
	// consume (which announces MfaVerified) ran before the account check, so
	// a disabled account was recorded as verified. A lost race or a refused
	// account now rolls the spent code back.
	// An enrolment challenge's code is the first of the authenticator set up
	// on it, which confirms it and mints its recovery codes — in this same
	// transaction, so a refused account or a lost race confirms nothing.
	// Where two_factor_enrolment is off, such a challenge completes nothing.
	var answer func(*pb.VerifyMfaResp)
	err = h.inTx(ctx, func(txCtx context.Context) error {
		if ch.GetEnrol() {
			if confirmEnrolment == nil {
				return UnauthenticatedMfaCode(errMfaChallengeInvalid)
			}
			ok, add, err := confirmEnrolment(txCtx, h, userID, req.GetCode(), thumbprint)
			if err != nil {
				return Unauthenticated(err)
			}
			if !ok {
				return UnauthenticatedMfaCode(errMfaChallengeInvalid)
			}
			answer = add
		} else if !h.verifyMfaCode(txCtx, userID, ch.GetCodeHash(), req.GetCode()) {
			return UnauthenticatedMfaCode(errMfaChallengeInvalid)
		}
		account, err := refuseUnsignableAccount(txCtx, h, userID)
		attempt.account = account
		if err != nil {
			return err
		}
		// Single-use consume — RETURNING user_id empty means another request
		// already consumed it (race); fail closed.
		consumed, err := h.Mutation.ConsumeMfaChallenge(txCtx, &pb.ConsumeMfaChallengeReq{ChallengeId: req.GetChallengeId(), Thumbprint: thumbprint})
		if err != nil {
			return Unauthenticated(err)
		}
		if consumed.GetUserId() == "" {
			return UnauthenticatedMfaCode(errMfaChallengeInvalid)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// The device is the key that signed THIS request — the challenged one: the
	// session is bound to it and passing the second factor trusts it. A
	// revoked one is refused even with the right code.
	dev, err := mintDevice(ctx, h, userID, thumbprint)
	attempt.deviceID = dev.id
	if err != nil {
		return nil, Unauthenticated(err)
	}
	// The trust this completion grants holds only if the account's device
	// trust was not revoked since the challenge was raised: the password the
	// SignIn checked may be the one a password change just replaced. A
	// challenge read without its creation time trusts nothing, and a
	// public-computer sign-in trusts nothing either (issueSession).
	token, expiresAt, err := issueSession(ctx, h, attempt, userID, dev, ch.GetCreatedAt())
	if err != nil {
		return nil, Unauthenticated(err)
	}
	out := &pb.VerifyMfaResp{UserId: userID, Token: token, PublicComputer: attempt.publicComputer, ExpiresAt: expiresAt}
	if answer != nil {
		answer(out)
	}
	return out, nil
}

// verifyMfaCode is the dual-path check: a confirmed TOTP user (with the
// built-in verifier on) is checked against their secret; everyone else is
// checked against the challenge's code hash (the event/fallback path).
func (h *AuthServiceHandler) verifyMfaCode(ctx context.Context, userID, codeHash, code string) bool {
	enrolled, row, err := h.totpEnrolled(ctx, userID)
	if err != nil {
		// Not "fall through to the code hash": an unreadable enrolment
		// cannot tell us the user is NOT on the TOTP path, and taking the
		// other branch would verify against a challenge code that a TOTP
		// user never receives. Fail the verification.
		return false
	}
	if enrolled && h.TwoFactorTOTP {
		plain, err := h.seedOf(ctx, row)
		if err != nil {
			return false
		}
		if ok, err := h.acceptTotp(ctx, row, plain, code); err != nil || ok {
			return ok && err == nil
		}
		// Not the authenticator's code: one of its recovery codes, or nothing.
		return h.acceptRecoveryCode(ctx, userID, code)
	}
	if codeHash == "" {
		return false
	}
	ok, _, _ := h.PasswordHash.VerifyAndRotate(codeHash, code, nil)
	return ok
}

// generateNumericCode returns a zero-padded random decimal code of n
// digits, using crypto/rand.
func generateNumericCode(n int) (string, error) {
	max := big.NewInt(1)
	for i := 0; i < n; i++ {
		max.Mul(max, big.NewInt(10))
	}
	v, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", fmt.Errorf("two_factor: generate code: %w", err)
	}
	return fmt.Sprintf("%0*d", n, v), nil
}

// totpIssuer is the name the authenticator app shows the entry under:
// totp_issuer, else the host the enrolment arrived on (without a port).
// Without either, the app would show the address alone, and someone with
// accounts at several services, all under one address, could not tell the
// entries apart.
func (h *AuthServiceHandler) totpIssuer(ctx context.Context) string {
	if h.TotpIssuer != "" {
		return h.TotpIssuer
	}
	host := hostFromMeta(ctx)
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}

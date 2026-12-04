package handlers

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// --- the key ---------------------------------------------------------------

func TestEmailKey(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// case and surrounding spaces, everywhere
		{"  Jane@Example.COM ", "jane@example.com"},
		// `+tag` dropped where `+` is sub-addressing
		{"jane+news@gmail.com", "jane@gmail.com"},
		{"jane+a+b@outlook.com", "jane@outlook.com"},
		{"jane+x@hotmail.com", "jane@hotmail.com"},
		{"jane+x@live.com", "jane@live.com"},
		{"jane+x@msn.com", "jane@msn.com"},
		{"jane+x@icloud.com", "jane@icloud.com"},
		{"jane+x@me.com", "jane@me.com"},
		{"jane+x@mac.com", "jane@mac.com"},
		{"jane+x@fastmail.com", "jane@fastmail.com"},
		{"jane+x@fastmail.fm", "jane@fastmail.fm"},
		{"jane+x@proton.me", "jane@proton.me"},
		{"jane+x@protonmail.com", "jane@protonmail.com"},
		{"jane+x@pm.me", "jane@pm.me"},
		{"JANE+X@GMAIL.COM", "jane@gmail.com"},
		// Gmail: dots too, and googlemail.com is gmail.com
		{"j.a.n.e@gmail.com", "jane@gmail.com"},
		{"J.ane+work@GoogleMail.com", "jane@gmail.com"},
		{"jane@googlemail.com", "jane@gmail.com"},
		// dots kept outside Gmail
		{"j.ane+x@outlook.com", "j.ane@outlook.com"},
		// a domain not listed keeps `+` and dots: there `a+b` may be its own mailbox
		{"jane+x@example.com", "jane+x@example.com"},
		{"j.ane@example.com", "j.ane@example.com"},
		{"jane+x@gmail.com.example", "jane+x@gmail.com.example"},
		{"jane+x@mail.gmail.com", "jane+x@mail.gmail.com"},
		// an internationalised domain is compared as written
		{"Jane+x@Bücher.example", "jane+x@bücher.example"},
		{"jane+x@xn--bcher-kva.example", "jane+x@xn--bcher-kva.example"},
		// shapes it does not read as local@domain: only lower-cased and trimmed
		{"", ""},
		{"   ", ""},
		{"no-at-sign", "no-at-sign"},
		{"Jane+X", "jane+x"},
		{"@gmail.com", "@gmail.com"},
		{"jane@", "jane@"},
		{`"a@b"+x@gmail.com`, `"a@b"+x@gmail.com`},
		{"a@b@gmail.com", "a@b@gmail.com"},
		// a fold that would leave nothing of the local part
		{"+tag@gmail.com", "+tag@gmail.com"},
		{"...@gmail.com", "...@gmail.com"},
		{".+x@googlemail.com", ".+x@googlemail.com"},
	} {
		if got := emailKey(tc.in); got != tc.want {
			t.Errorf("emailKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The key is idempotent: a key is its own key, or a stored key would not be
// what a lookup computes from it.
func TestEmailKey_IsItsOwnKey(t *testing.T) {
	for _, in := range []string{"J.ane+x@GoogleMail.com", "jane+x@outlook.com", "jane+x@example.com", "+@gmail.com", "x"} {
		k := emailKey(in)
		if again := emailKey(k); again != k {
			t.Errorf("emailKey(emailKey(%q)) = %q, want %q", in, again, k)
		}
	}
}

func TestEmailKeyFor_AllowWritesNoKey(t *testing.T) {
	reject := &AuthServiceHandler{}
	if got := reject.emailKeyFor("jane+x@gmail.com"); got != "jane@gmail.com" {
		t.Errorf("default (reject): key %q, want jane@gmail.com", got)
	}
	allow := &AuthServiceHandler{EmailAliases: emailAliasesAllow}
	if got := allow.emailKeyFor("jane+x@gmail.com"); got != "" {
		t.Errorf("allow: key %q, want none (NULL) — the address alone decides", got)
	}
	if !reject.sameMailbox("jane@gmail.com", "J.ane+work@googlemail.com") {
		t.Error("reject: an alias is not the same mailbox")
	}
	if allow.sameMailbox("jane@gmail.com", "jane+work@gmail.com") {
		t.Error("allow: an alias counted as the same mailbox")
	}
	if !allow.sameMailbox("jane@gmail.com", " Jane@Gmail.com") {
		t.Error("allow: case and spaces must still not split an address")
	}
}

func TestValidateConfig_EmailAliases(t *testing.T) {
	for _, v := range []string{"", emailAliasesReject, emailAliasesAllow} {
		if err := checkEmailAliases(&AuthServiceHandler{EmailAliases: v}); err != nil {
			t.Errorf("email_aliases=%q refused: %v", v, err)
		}
	}
	err := ValidateConfig(&AuthServiceHandler{EmailAliases: "merge", DeliveryRecipient: testRecipient})
	if err == nil || !strings.Contains(err.Error(), "email_aliases") {
		t.Errorf("email_aliases=merge booted: %v", err)
	}
}

// --- a store with both unique indexes ------------------------------------
//
// mailboxStore keeps rows the way the User table does: email unique, and
// email_key unique where it is not NULL. GetUserByEmail answers what the
// statement does — the exact address first, else the key ("" matches
// nothing, as `email_key = ''` matches no NULL).

type mailboxRow struct {
	id, email, key string // key "" = NULL
	created        time.Time
	verified       bool
	hash           string
}

type mailboxStore struct {
	*roundTripStore
	mu   sync.Mutex
	rows []*mailboxRow

	linked []*pb.CreateOAuthIdentityReq
	// raceSetOnce makes the first SetUserEmailKey lose to another writer.
	raceSetOnce func(s *mailboxStore)
}

func newMailboxStore() *mailboxStore { return &mailboxStore{roundTripStore: newRoundTripStore()} }

func (s *mailboxStore) add(id, email, key string, created time.Time) *mailboxRow {
	r := &mailboxRow{id: id, email: email, key: key, created: created}
	s.rows = append(s.rows, r)
	return r
}

func (s *mailboxStore) byID(id string) *mailboxRow {
	for _, r := range s.rows {
		if r.id == id {
			return r
		}
	}
	return nil
}

func (s *mailboxStore) keyTaken(key, except string) bool {
	if key == "" {
		return false
	}
	for _, r := range s.rows {
		if r.key == key && r.id != except {
			return true
		}
	}
	return false
}

var errMailboxUnique = status.Error(codes.AlreadyExists, "already exists")

func (r *mailboxRow) user() *pb.User {
	u := &pb.User{Id: r.id, Email: r.email, PasswordHash: r.hash, CreatedAt: timestamppb.New(r.created)}
	if r.key != "" {
		u.EmailKey = r.key
	}
	if r.verified {
		u.EmailVerifiedAt = timestamppb.New(r.created)
	}
	return u
}

func (s *mailboxStore) CreateUser(_ context.Context, in *pb.CreateUserReq, _ ...grpc.CallOption) (*pb.CreateUserResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if r.email == in.GetEmail() {
			return nil, errMailboxUnique
		}
	}
	if s.keyTaken(in.GetEmailKey(), "") {
		return nil, errMailboxUnique
	}
	r := s.add(fmt.Sprintf("u-%d", len(s.rows)+1), in.GetEmail(), in.GetEmailKey(), time.Now())
	r.hash = in.GetPasswordHash()
	return &pb.CreateUserResp{User: r.user()}, nil
}

func (s *mailboxStore) GetUserByEmail(_ context.Context, in *pb.GetUserByEmailReq, _ ...grpc.CallOption) (*pb.GetUserByEmailResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if r.email == in.GetEmail() {
			return &pb.GetUserByEmailResp{User: r.user()}, nil
		}
	}
	if k := in.GetEmailKey(); k != "" {
		for _, r := range s.rows {
			if r.key == k {
				return &pb.GetUserByEmailResp{User: r.user()}, nil
			}
		}
	}
	return nil, status.Error(codes.NotFound, "no rows")
}

func (s *mailboxStore) GetUserById(_ context.Context, in *pb.GetUserByIdReq, _ ...grpc.CallOption) (*pb.GetUserByIdResp, error) {
	if r := s.byID(in.GetUserId()); r != nil {
		return &pb.GetUserByIdResp{User: r.user()}, nil
	}
	return nil, status.Error(codes.NotFound, "no rows")
}

func (s *mailboxStore) ListUsersWithoutEmailKey(_ context.Context, in *pb.ListUsersWithoutEmailKeyReq, _ ...grpc.CallOption) (*pb.ListUsersWithoutEmailKeyResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	after := in.GetAfterCreatedAt().AsTime()
	var out []*mailboxRow
	for _, r := range s.rows {
		if r.key != "" {
			continue
		}
		if r.created.After(after) || (r.created.Equal(after) && r.id > in.GetAfterId()) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].created.Equal(out[j].created) {
			return out[i].created.Before(out[j].created)
		}
		return out[i].id < out[j].id
	})
	if len(out) > int(in.GetLimit()) {
		out = out[:in.GetLimit()]
	}
	resp := &pb.ListUsersWithoutEmailKeyResp{}
	for _, r := range out {
		resp.Users = append(resp.Users, &pb.UserWithoutEmailKey{Id: r.id, Email: r.email, CreatedAt: timestamppb.New(r.created)})
	}
	return resp, nil
}

func (s *mailboxStore) GetUserByEmailKey(_ context.Context, in *pb.GetUserByEmailKeyReq, _ ...grpc.CallOption) (*pb.GetUserByEmailKeyResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if r.key == in.GetEmailKey() {
			return &pb.GetUserByEmailKeyResp{Id: r.id, CreatedAt: timestamppb.New(r.created)}, nil
		}
	}
	return nil, status.Error(codes.NotFound, "no rows")
}

func (s *mailboxStore) SetUserEmailKey(_ context.Context, in *pb.SetUserEmailKeyReq, _ ...grpc.CallOption) (*pb.SetUserEmailKeyResp, error) {
	if race := s.raceSetOnce; race != nil {
		s.raceSetOnce = nil
		race(s)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byID(in.GetUserId())
	if r == nil || r.key != "" {
		return nil, status.Error(codes.NotFound, "no rows")
	}
	if s.keyTaken(in.GetEmailKey(), r.id) {
		return nil, errMailboxUnique
	}
	r.key = in.GetEmailKey()
	return &pb.SetUserEmailKeyResp{UserId: r.id}, nil
}

func (s *mailboxStore) MoveUserEmailKey(_ context.Context, in *pb.MoveUserEmailKeyReq, _ ...grpc.CallOption) (*pb.MoveUserEmailKeyResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	holder, r := s.byID(in.GetHolderId()), s.byID(in.GetUserId())
	if holder != nil && holder.key == in.GetEmailKey() {
		holder.key = ""
	}
	if r == nil || r.key != "" {
		return nil, status.Error(codes.NotFound, "no rows")
	}
	if s.keyTaken(in.GetEmailKey(), r.id) {
		return nil, errMailboxUnique
	}
	r.key = in.GetEmailKey()
	return &pb.MoveUserEmailKeyResp{UserId: r.id}, nil
}

func (s *mailboxStore) GetOAuthIdentity(context.Context, *pb.GetOAuthIdentityReq, ...grpc.CallOption) (*pb.GetOAuthIdentityResp, error) {
	return nil, status.Error(codes.NotFound, "no rows")
}

func (s *mailboxStore) CreateOAuthIdentity(_ context.Context, in *pb.CreateOAuthIdentityReq, _ ...grpc.CallOption) (*pb.CreateOAuthIdentityResp, error) {
	s.linked = append(s.linked, in)
	return &pb.CreateOAuthIdentityResp{Identity: &pb.OAuthIdentity{UserId: in.GetUserId()}}, nil
}

// --- sign-up, sign-in -----------------------------------------------------

func TestSignUp_AnAliasOfAnAccountIsRefused(t *testing.T) {
	const password = "correct horse battery staple"
	for _, alias := range []string{"jane+1@gmail.com", "J.ane@gmail.com", "jane@googlemail.com", "jane+promo@googlemail.com"} {
		pinConsoleActivation(t)
		s := newMailboxStore()
		h := &AuthServiceHandler{Query: s, Mutation: s, PasswordHash: testPasswordSettings()}
		if _, err := h.SignUp(mintCtx(), &pb.SignUpReq{Email: "jane@gmail.com", Password: password}); err != nil {
			t.Fatalf("SignUp jane@gmail.com: %v", err)
		}
		_, err := h.SignUp(mintCtx(), &pb.SignUpReq{Email: alias, Password: password})
		if status.Code(err) != codes.AlreadyExists {
			t.Errorf("reject: SignUp %q beside jane@gmail.com = %v, want AlreadyExists — one inbox, two accounts", alias, err)
		}
		if len(s.rows) != 1 {
			t.Errorf("reject: %d accounts for one mailbox", len(s.rows))
		}
	}
}

func TestSignUp_AllowKeepsAliasesApart(t *testing.T) {
	pinConsoleActivation(t)
	const password = "correct horse battery staple"
	s := newMailboxStore()
	h := &AuthServiceHandler{Query: s, Mutation: s, PasswordHash: testPasswordSettings(), EmailAliases: emailAliasesAllow}
	for _, e := range []string{"jane@gmail.com", "jane+1@gmail.com", "j.ane@gmail.com"} {
		if _, err := h.SignUp(mintCtx(), &pb.SignUpReq{Email: e, Password: password}); err != nil {
			t.Fatalf("allow: SignUp %q: %v", e, err)
		}
	}
	for _, r := range s.rows {
		if r.key != "" {
			t.Errorf("allow wrote a key %q for %q — it must write NULL, so a later switch to reject is a backfill", r.key, r.email)
		}
	}
	// And the same address is still one account, whatever its case.
	if _, err := h.SignUp(mintCtx(), &pb.SignUpReq{Email: "JANE@gmail.com", Password: password}); status.Code(err) != codes.AlreadyExists {
		t.Errorf("allow: a second account for the same address: %v", err)
	}
}

// Sign-in finds the account by its mailbox: jane+1@gmail.com is jane's inbox,
// so it signs in to jane's account with jane's password.
func TestSignIn_ByAnAliasFindsTheAccount(t *testing.T) {
	pinConsoleActivation(t)
	const password = "correct horse battery staple"
	s := newMailboxStore()
	h := &AuthServiceHandler{Query: s, Mutation: s, PasswordHash: testPasswordSettings()}
	if _, err := h.SignUp(mintCtx(), &pb.SignUpReq{Email: "jane@gmail.com", Password: password}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	resp, err := h.SignIn(mintCtx(), &pb.SignInReq{Email: "J.ane+work@googlemail.com", Password: password})
	if err != nil {
		t.Fatalf("an alias of the account's address could not sign in: %v", err)
	}
	if resp.GetUserId() != "u-1" {
		t.Errorf("signed in to %q, want u-1", resp.GetUserId())
	}

	h.EmailAliases = emailAliasesAllow
	if _, err := h.SignIn(mintCtx(), &pb.SignInReq{Email: "jane+work@gmail.com", Password: password}); err == nil {
		t.Error("allow: an alias signed in to the account — under allow it is another address")
	}
}

// The lookup sends both halves: the address as typed (normalised) and its key.
func TestUserByEmailReq(t *testing.T) {
	got := (&AuthServiceHandler{}).userByEmailReq(" Jane+X@Gmail.com ")
	if got.GetEmail() != "jane+x@gmail.com" || got.GetEmailKey() != "jane@gmail.com" {
		t.Errorf("reject: lookup %+v", got)
	}
	got = (&AuthServiceHandler{EmailAliases: emailAliasesAllow}).userByEmailReq(" Jane+X@Gmail.com ")
	if got.GetEmail() != "jane+x@gmail.com" || got.GetEmailKey() != "" {
		t.Errorf("allow: lookup %+v", got)
	}
}

// --- OAuth linking ---------------------------------------------------------

// A provider that verified jane+x@gmail.com vouches for jane@gmail.com's
// inbox: the identity links to that (verified) account instead of creating a
// second account for the same mailbox.
func TestOAuthAutoLink_ByTheMailbox(t *testing.T) {
	s := newMailboxStore()
	r := s.add("jane-id", "jane@gmail.com", "jane@gmail.com", time.Now())
	r.verified = true
	h := &AuthServiceHandler{Query: s, Mutation: s}
	id, err := h.findOAuthAccount(context.Background(), "p1", "sub-1", "Jane+X@gmail.com", true)
	if err != nil {
		t.Fatalf("findOAuthAccount: %v", err)
	}
	if id != "jane-id" || len(s.linked) != 1 || s.linked[0].GetUserId() != "jane-id" {
		t.Errorf("linked to %q (%v), want jane-id", id, s.linked)
	}

	// allow: another address, so no account — OAuthExchange creates one.
	s.linked = nil
	h.EmailAliases = emailAliasesAllow
	id, err = h.findOAuthAccount(context.Background(), "p1", "sub-2", "jane+x@gmail.com", true)
	if err != nil || id != "" || len(s.linked) != 0 {
		t.Errorf("allow: an alias linked to %q (%v, %v)", id, s.linked, err)
	}
}

// The OAuth account creation writes the key, so a second provider identity
// for an alias cannot create a second account for the mailbox.
func TestOAuthCreate_WritesTheKey(t *testing.T) {
	s := newMailboxStore()
	h := &AuthServiceHandler{Query: s, Mutation: s, PasswordHash: testPasswordSettings()}
	if _, err := h.createOAuthUserTx(context.Background(), "jane+a@gmail.com", "h", signupRoles{}, false); err != nil {
		t.Fatalf("create: %v", err)
	}
	if s.rows[0].key != "jane@gmail.com" {
		t.Errorf("key %q, want jane@gmail.com", s.rows[0].key)
	}
	if _, err := h.createOAuthUserTx(context.Background(), "jane+b@gmail.com", "h", signupRoles{}, false); !isEmailTaken(err) {
		t.Errorf("a second account for the mailbox: %v", err)
	}
}

// --- invitations -----------------------------------------------------------

// keyRecordingInvite records the key the claim was asked with.
type keyRecordingInvite struct {
	*inviteTokenMock
	claimedKey string
}

func (m *keyRecordingInvite) ConsumeOrgInviteByToken(ctx context.Context, in *pb.ConsumeOrgInviteByTokenReq, o ...grpc.CallOption) (*pb.ConsumeOrgInviteByTokenResp, error) {
	m.claimedKey = in.GetEmailKey()
	return m.inviteTokenMock.ConsumeOrgInviteByToken(ctx, in, o...)
}

// An invitation bound to jane@gmail.com is accepted by the account
// jane+work@gmail.com: the link reached that inbox.
func TestAcceptOrgInvite_BoundToAnAliasOfTheAccount(t *testing.T) {
	withRealSeams(t)
	m := &keyRecordingInvite{inviteTokenMock: &inviteTokenMock{pendingEmail: "jane@gmail.com", accountEmail: "jane+work@gmail.com"}}
	h := &AuthServiceHandler{Query: m, Mutation: m}
	if _, err := h.AcceptOrgInvite(ctxWithCaller("u1"), &pb.AcceptOrgInviteReq{Token: "secret"}); err != nil {
		t.Fatalf("reject: an invitation to the account's own mailbox was refused: %v", err)
	}
	if m.claimedKey != "jane@gmail.com" {
		t.Errorf("the claim matched on key %q, want jane@gmail.com", m.claimedKey)
	}

	m = &keyRecordingInvite{inviteTokenMock: &inviteTokenMock{pendingEmail: "jane@gmail.com", accountEmail: "jane+work@gmail.com"}}
	h = &AuthServiceHandler{Query: m, Mutation: m, EmailAliases: emailAliasesAllow}
	if _, err := h.AcceptOrgInvite(ctxWithCaller("u1"), &pb.AcceptOrgInviteReq{Token: "secret"}); err == nil {
		t.Error("allow: an invitation bound to another address was accepted")
	}
}

// inviteGateKeyMock answers the invite-only gate: no link, and the address
// lookup matches on the address or the key, as ListPendingInvitesForEmail does.
type inviteGateKeyMock struct {
	pb.AuthQueryClient
	invited string // the invitation's address
	asked   *pb.ListPendingInvitesForEmailReq
}

func (m *inviteGateKeyMock) ListPendingInvitesForEmail(_ context.Context, in *pb.ListPendingInvitesForEmailReq, _ ...grpc.CallOption) (*pb.ListPendingInvitesForEmailResp, error) {
	m.asked = in
	if in.GetEmail() == m.invited || (in.GetEmailKey() != "" && in.GetEmailKey() == emailKey(m.invited)) {
		return &pb.ListPendingInvitesForEmailResp{Invites: []*pb.PendingInviteRow{{InviteId: "i1", OrgId: "org-1"}}}, nil
	}
	return &pb.ListPendingInvitesForEmailResp{}, nil
}

func (m *inviteGateKeyMock) GetPendingOrgInviteByToken(context.Context, *pb.GetPendingOrgInviteByTokenReq, ...grpc.CallOption) (*pb.GetPendingOrgInviteByTokenResp, error) {
	return &pb.GetPendingOrgInviteByTokenResp{OrgId: "org-1", Email: m.invited}, nil
}

// Sign-up under invite_only: an invitation to jane@gmail.com admits the
// registration jane+x@gmail.com — by the address lookup and by the link.
func TestInviteOnlyGate_MatchesTheMailbox(t *testing.T) {
	m := &inviteGateKeyMock{invited: "jane@gmail.com"}
	h := &AuthServiceHandler{Query: m, InviteOnly: true}
	if err := requirePendingInvite(context.Background(), h, "jane+x@gmail.com", ""); err != nil {
		t.Errorf("reject: an invitation to the mailbox did not admit its alias: %v", err)
	}
	if m.asked.GetEmailKey() != "jane@gmail.com" {
		t.Errorf("the lookup asked key %q", m.asked.GetEmailKey())
	}
	if err := requirePendingInvite(context.Background(), h, "jane+x@gmail.com", "tok"); err != nil {
		t.Errorf("reject: the link bound to the mailbox did not admit its alias: %v", err)
	}
	if err := requirePendingInvite(context.Background(), h, "bob@gmail.com", ""); err == nil {
		t.Error("another mailbox was admitted")
	}

	h.EmailAliases = emailAliasesAllow
	if err := requirePendingInvite(context.Background(), h, "jane+x@gmail.com", ""); err == nil {
		t.Error("allow: an alias was admitted by another address's invitation")
	}
}

// memberMailboxStore: jane-id is a live member of org-1.
type memberMailboxStore struct{ *mailboxStore }

func (m memberMailboxStore) GetOrgMember(_ context.Context, in *pb.GetOrgMemberReq, _ ...grpc.CallOption) (*pb.GetOrgMemberResp, error) {
	if in.GetUserId() == "jane-id" && in.GetOrgId() == "org-1" {
		return &pb.GetOrgMemberResp{UserId: "jane-id"}, nil
	}
	return nil, status.Error(codes.NotFound, "no rows")
}

// Intake: inviting jane+1@gmail.com into an organization jane@gmail.com is
// already a member of is inviting the member again.
func TestInvite_AnAliasOfAMemberIsRefused(t *testing.T) {
	s := newMailboxStore()
	s.add("jane-id", "jane@gmail.com", "jane@gmail.com", time.Now())
	h := &AuthServiceHandler{Query: memberMailboxStore{s}, Mutation: s}
	if err := h.refuseInviteForMember(context.Background(), "org-1", "jane+1@gmail.com"); status.Code(err) != codes.AlreadyExists {
		t.Errorf("reject: an alias of a member was invited: %v", err)
	}
	h.EmailAliases = emailAliasesAllow
	if err := h.refuseInviteForMember(context.Background(), "org-1", "jane+1@gmail.com"); err != nil {
		t.Errorf("allow: another address was refused as the member: %v", err)
	}
}

// --- the backfill ----------------------------------------------------------

func captureCollisions(t *testing.T) *[]emailKeyCollisionError {
	t.Helper()
	var got []emailKeyCollisionError
	var mu sync.Mutex
	orig := reportEmailKeyCollision
	reportEmailKeyCollision = func(_ context.Context, err error) {
		var c emailKeyCollisionError
		if !errors.As(err, &c) {
			t.Errorf("reported %v, not a collision", err)
		}
		if strings.Contains(err.Error(), "@") {
			t.Errorf("the collision report carries an address: %v", err)
		}
		mu.Lock()
		got = append(got, c)
		mu.Unlock()
	}
	t.Cleanup(func() { reportEmailKeyCollision = orig })
	return &got
}

func TestEmailKeyBackfill_KeysEveryAccountAndKeepsTheOldest(t *testing.T) {
	collisions := captureCollisions(t)
	origBatch := emailKeyBackfillBatch
	emailKeyBackfillBatch = 2 // page over several batches
	t.Cleanup(func() { emailKeyBackfillBatch = origBatch })

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := newMailboxStore()
	s.add("a", "jane@gmail.com", "", t0)
	s.add("b", "j.ane+x@gmail.com", "", t0.Add(time.Hour)) // jane's mailbox, later
	s.add("c", "bob@example.com", "", t0.Add(2*time.Hour))
	s.add("d", "bob+x@example.com", "", t0.Add(3*time.Hour)) // not listed: its own mailbox
	s.add("e", "carol@outlook.com", "", t0.Add(4*time.Hour))
	s.add("f", "Carol+Shop@Outlook.com", "", t0.Add(4*time.Hour)) // same instant: the id decides
	h := &AuthServiceHandler{Query: s, Mutation: s}

	if err := h.emailKeyBackfillPass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	want := map[string]string{
		"a": "jane@gmail.com", "b": "",
		"c": "bob@example.com", "d": "bob+x@example.com",
		"e": "carol@outlook.com", "f": "",
	}
	for id, key := range want {
		if got := s.byID(id).key; got != key {
			t.Errorf("account %s: key %q, want %q", id, got, key)
		}
	}
	if len(s.rows) != 6 {
		t.Errorf("rows merged or lost: %d", len(s.rows))
	}
	wantC := []emailKeyCollisionError{{kept: "a", without: "b"}, {kept: "e", without: "f"}}
	if fmt.Sprint(*collisions) != fmt.Sprint(wantC) {
		t.Errorf("collisions reported %v, want %v", *collisions, wantC)
	}

	// Idempotent: a second pass (the next boot, another replica) changes
	// nothing, and reports the unresolved collisions again.
	*collisions = nil
	if err := h.emailKeyBackfillPass(context.Background()); err != nil {
		t.Fatalf("second pass: %v", err)
	}
	for id, key := range want {
		if got := s.byID(id).key; got != key {
			t.Errorf("second pass moved account %s's key to %q", id, got)
		}
	}
	if len(*collisions) != 2 {
		t.Errorf("second pass reported %v", *collisions)
	}
}

// An account that signed up between the deploy and the backfill holds the
// key of an older one: the key moves to the older, the newer keeps NULL.
func TestEmailKeyBackfill_TheOlderAccountTakesTheKeyFromANewerOne(t *testing.T) {
	collisions := captureCollisions(t)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := newMailboxStore()
	s.add("old", "jane@gmail.com", "", t0)
	s.add("new", "jane+1@gmail.com", "jane@gmail.com", t0.Add(time.Hour))
	h := &AuthServiceHandler{Query: s, Mutation: s}
	if err := h.emailKeyBackfillPass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if s.byID("old").key != "jane@gmail.com" || s.byID("new").key != "" {
		t.Errorf("keys old=%q new=%q, want the older to hold it", s.byID("old").key, s.byID("new").key)
	}
	if len(*collisions) != 1 || (*collisions)[0] != (emailKeyCollisionError{kept: "old", without: "new"}) {
		t.Errorf("collisions %v", *collisions)
	}
}

// A write that loses a race (a sign-up, another replica) reads the holder
// again rather than failing the pass or keying twice.
func TestEmailKeyBackfill_ALostRaceReadsAgain(t *testing.T) {
	collisions := captureCollisions(t)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := newMailboxStore()
	s.add("old", "jane@gmail.com", "", t0)
	s.raceSetOnce = func(s *mailboxStore) {
		s.add("racer", "jane+r@gmail.com", "jane@gmail.com", t0.Add(time.Hour))
	}
	h := &AuthServiceHandler{Query: s, Mutation: s}
	if err := h.emailKeyBackfillPass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if s.byID("old").key != "jane@gmail.com" || s.byID("racer").key != "" {
		t.Errorf("keys old=%q racer=%q", s.byID("old").key, s.byID("racer").key)
	}
	if len(*collisions) != 1 {
		t.Errorf("collisions %v", *collisions)
	}
}

// After the backfill, both accounts of a collision still sign in: the one
// without a key by its exact address (the lookup tries it first), the one
// with the key by its address and by every alias.
func TestEmailKeyBackfill_TheAccountWithoutAKeyStillSignsIn(t *testing.T) {
	captureCollisions(t)
	pinConsoleActivation(t)
	const password = "correct horse battery staple"
	hash, err := testPasswordSettings().Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := newMailboxStore()
	s.add("a", "jane@gmail.com", "", t0).hash = hash
	s.add("b", "j.ane@gmail.com", "", t0.Add(time.Hour)).hash = hash
	h := &AuthServiceHandler{Query: s, Mutation: s, PasswordHash: testPasswordSettings()}
	if err := h.emailKeyBackfillPass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	for typed, want := range map[string]string{
		"j.ane@gmail.com":   "b", // its own exact address
		"jane@gmail.com":    "a",
		"jane+x@gmail.com":  "a", // an alias: the key's holder
		"ja.ne@gmail.com":   "a",
		" J.ANE@gmail.com ": "b",
	} {
		resp, err := h.SignIn(mintCtx(), &pb.SignInReq{Email: typed, Password: password})
		if err != nil {
			t.Errorf("SignIn %q: %v", typed, err)
			continue
		}
		if resp.GetUserId() != want {
			t.Errorf("SignIn %q reached %q, want %q", typed, resp.GetUserId(), want)
		}
	}
}

// A pass that fails is retried; a pass that panics does not take the bundle
// down. Shutdown stops the goroutine.
func TestEmailKeyBackfill_RetriesAndStops(t *testing.T) {
	origFirst := emailKeyBackfillFirstRetry
	emailKeyBackfillFirstRetry = time.Millisecond
	t.Cleanup(func() { emailKeyBackfillFirstRetry = origFirst })
	var mu sync.Mutex
	var failures []error
	origFail := reportEmailKeyBackfillFailure
	reportEmailKeyBackfillFailure = func(_ context.Context, err error) {
		mu.Lock()
		failures = append(failures, err)
		mu.Unlock()
	}
	t.Cleanup(func() { reportEmailKeyBackfillFailure = origFail })

	f := &flakyBackfillStore{mailboxStore: newMailboxStore(), failures: 2}
	f.add("a", "jane+x@gmail.com", "", time.Now())
	h := &AuthServiceHandler{Query: f, Mutation: f}
	h.StartEmailKeyBackfill()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		key := f.byID("a").key
		f.mu.Unlock()
		if key != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the backfill never finished after its failures")
		}
		time.Sleep(time.Millisecond)
	}
	if err := h.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(failures) != 2 || !strings.Contains(failures[1].Error(), "panic") {
		t.Errorf("failures reported: %v", failures)
	}
}

// flakyBackfillStore fails its first read and panics on its second.
type flakyBackfillStore struct {
	*mailboxStore
	failures int
}

func (f *flakyBackfillStore) ListUsersWithoutEmailKey(ctx context.Context, in *pb.ListUsersWithoutEmailKeyReq, o ...grpc.CallOption) (*pb.ListUsersWithoutEmailKeyResp, error) {
	f.mu.Lock()
	n := f.failures
	f.failures--
	f.mu.Unlock()
	switch n {
	case 2:
		return nil, status.Error(codes.Unavailable, "storage not up")
	case 1:
		panic("column email_key does not exist")
	}
	return f.mailboxStore.ListUsersWithoutEmailKey(ctx, in, o...)
}

func TestEmailKeyBackfill_NotUnderAllow(t *testing.T) {
	h := &AuthServiceHandler{EmailAliases: emailAliasesAllow}
	h.StartEmailKeyBackfill()
	if h.backfill != nil {
		t.Error("allow started a backfill — it writes no keys, so there is nothing to fill")
	}
	if err := h.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
}

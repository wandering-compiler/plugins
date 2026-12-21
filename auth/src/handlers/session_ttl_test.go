package handlers

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// ttlMutationMock captures the expires_at the service-tier handler
// stamps on a freshly minted session token.
type ttlMutationMock struct {
	pb.AuthMutationClient
	gotExpiresAt *timestamppb.Timestamp
	called       bool
}

func (m *ttlMutationMock) IssueToken(ctx context.Context, in *pb.IssueTokenReq, _ ...grpc.CallOption) (*pb.IssueTokenResp, error) {
	m.gotExpiresAt, m.called = in.GetExpiresAt(), true
	return &pb.IssueTokenResp{Token: &pb.UserToken{Token: "tok"}}, nil
}

// sessionTokenExpiry returns NOW + the configured TTL.
func TestSessionTokenExpiry_ConfiguredTTL(t *testing.T) {
	h := &AuthServiceHandler{SessionTokenTTLSeconds: 3600}
	before := time.Now()
	got := h.sessionTokenExpiry()
	after := time.Now()
	if got == nil {
		t.Fatal("sessionTokenExpiry must not be nil for a configured TTL")
	}
	exp := got.AsTime()
	if exp.Before(before.Add(3600*time.Second).Add(-2*time.Second)) ||
		exp.After(after.Add(3600*time.Second).Add(2*time.Second)) {
		t.Errorf("expiry %v not ~NOW+3600s", exp)
	}
}

// An unset (0 / negative) TTL falls back to the 30-day default —
// never a NULL / unbounded session token.
func TestSessionTokenExpiry_DefaultWhenUnset(t *testing.T) {
	for _, ttl := range []int{0, -5} {
		h := &AuthServiceHandler{SessionTokenTTLSeconds: ttl}
		got := h.sessionTokenExpiry()
		if got == nil {
			t.Fatalf("ttl=%d: default must still produce an expiry", ttl)
		}
		d := time.Until(got.AsTime())
		if d < 29*24*time.Hour || d > 31*24*time.Hour {
			t.Errorf("ttl=%d: default expiry ~30d expected, got %v", ttl, d)
		}
	}
}

// The mint path stamps the expiry into the issued token — wiring proof for
// issueSession.
func TestIssueSession_StampsExpiry(t *testing.T) {
	m := &ttlMutationMock{}
	h := &AuthServiceHandler{Mutation: m, SessionTokenTTLSeconds: 3600}
	_, answered, err := issueSession(context.Background(), h, beginSignIn(context.Background(), pb.SignInMethod_SIGN_IN_METHOD_PASSWORD), "user-1", signInDevice{id: "dev-1"}, nil)
	if err != nil {
		t.Fatalf("issueSession: %v", err)
	}
	if !m.called {
		t.Fatal("issueSession must call a mint RPC")
	}
	if m.gotExpiresAt == nil {
		t.Fatal("minted session token must carry expires_at (TTL not wired)")
	}
	// The mint answers the very expiry it stored: a web session's cookie
	// lives exactly as long as the session (the gateway's Max-Age).
	if answered == nil || !answered.AsTime().Equal(m.gotExpiresAt.AsTime()) {
		t.Fatalf("issueSession answered expires_at %v, want the stored %v", answered, m.gotExpiresAt)
	}
	if d := time.Until(answered.AsTime()); d < 59*time.Minute || d > time.Hour {
		t.Errorf("answered expiry in %v, want ~1h (session_token_ttl_seconds=3600)", d)
	}

	// A public computer's session answers the public lifetime.
	m = &ttlMutationMock{}
	h = &AuthServiceHandler{Mutation: m, SessionTokenTTLSeconds: 3600, PublicSessionTTLSeconds: 600}
	attempt := beginSignIn(context.Background(), pb.SignInMethod_SIGN_IN_METHOD_PASSWORD)
	attempt.publicComputer = true
	_, answered, err = issueSession(context.Background(), h, attempt, "user-1", signInDevice{id: "dev-1"}, nil)
	if err != nil {
		t.Fatalf("public issueSession: %v", err)
	}
	if answered == nil || !answered.AsTime().Equal(m.gotExpiresAt.AsTime()) {
		t.Fatalf("public: answered %v, stored %v", answered, m.gotExpiresAt)
	}
	if d := time.Until(answered.AsTime()); d < 9*time.Minute || d > 10*time.Minute {
		t.Errorf("public: answered expiry in %v, want ~10m (public_session_ttl_seconds=600)", d)
	}
}

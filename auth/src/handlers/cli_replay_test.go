package handlers

import (
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// cliApprove runs CliAuthorize and answers the exchange that redeems its code.
func cliApprove(t *testing.T, h *AuthServiceHandler, redirect string) *pb.CliTokenReq {
	t.Helper()
	v := validVerifier()
	a, err := h.CliAuthorize(sessionCallerCtx("u1", "sess-1"), &pb.CliAuthorizeReq{CodeChallenge: pkceChallenge(v), RedirectUri: redirect})
	if err != nil {
		t.Fatalf("CliAuthorize: %v", err)
	}
	return &pb.CliTokenReq{Code: a.GetCode(), CodeVerifier: v}
}

const cliLoopback = "http://127.0.0.1:54123/cb"

// A code presented again after it was redeemed ends the session it minted,
// whoever presents it and with whatever verifier; the answer is the refusal of
// any other bad code.
func TestCliToken_AReplayedCodeEndsItsSession(t *testing.T) {
	m := newCliMock()
	h := newCliHandler(m)
	req := cliApprove(t, h, cliLoopback)
	got, err := h.CliToken(mintCtx(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.revoked) != 0 {
		t.Fatalf("the first exchange revoked %v", m.revoked)
	}
	_, err = h.CliToken(mintCtx(), &pb.CliTokenReq{Code: req.GetCode(), CodeVerifier: validVerifier() + "x"})
	_, unknown := h.CliToken(mintCtx(), &pb.CliTokenReq{Code: "never-issued", CodeVerifier: validVerifier()})
	if status.Code(err) != codes.Unauthenticated || err.Error() != unknown.Error() {
		t.Errorf("a replay is told apart from an unknown code: %v / %v", err, unknown)
	}
	if !slices.Equal(m.revoked, []string{sha256Hex(got.GetToken())}) {
		t.Errorf("revoked %v, want the session the code minted", m.revoked)
	}
}

// A replay that lands between the redemption and the session's record leaves
// nothing to mint: the exchange it raced is refused too.
func TestCliToken_AReplayRacingTheExchangeMintsNothing(t *testing.T) {
	m := newCliMock()
	h := newCliHandler(m)
	req := cliApprove(t, h, cliLoopback)
	m.beforeLink = func() {
		m.beforeLink = nil
		if _, err := h.CliToken(mintCtx(), req); status.Code(err) != codes.Unauthenticated {
			t.Errorf("the replay was answered: %v", err)
		}
	}
	if resp, err := h.CliToken(mintCtx(), req); status.Code(err) != codes.Unauthenticated || resp.GetToken() != "" {
		t.Errorf("the raced exchange answered %v, %v", resp, err)
	}
}

// A store that cannot end the session says so: the replay is not passed over.
func TestCliToken_AReplayWhoseRevocationFailsIsAnOutage(t *testing.T) {
	m := newCliMock()
	h := newCliHandler(m)
	req := cliApprove(t, h, cliLoopback)
	if _, err := h.CliToken(mintCtx(), req); err != nil {
		t.Fatal(err)
	}
	m.revokeErr = status.Error(codes.Unavailable, "store down")
	if _, err := h.CliToken(mintCtx(), req); status.Code(err) != codes.Unavailable {
		t.Errorf("err = %v, want Unavailable", err)
	}
}

// The approving browser's "this is a public computer" holds for the app it
// signs in to.
func TestCliToken_InheritsThePublicComputer(t *testing.T) {
	for _, public := range []bool{true, false} {
		m := newCliMock()
		m.sessionPublic = public
		h := newCliHandler(m)
		resp, err := h.CliToken(mintCtx(), cliApprove(t, h, cliLoopback))
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetPublicComputer() != public || m.issuedReq.GetPublicComputer() != public {
			t.Errorf("approved on a public computer = %v: answered %v, minted %v", public, resp.GetPublicComputer(), m.issuedReq.GetPublicComputer())
		}
	}
}

// With loopback redirects off, a registered client is the only one approved.
func TestCliAuthorize_LoopbackOff(t *testing.T) {
	m := newCliMock()
	m.registered = map[[2]string]bool{{"web", "https://app.example.com/cb"}: true}
	h := newCliHandler(m)
	h.CliLoopbackOff = true
	ask := func(client, redirect string) error {
		_, err := h.CliAuthorize(sessionCallerCtx("u1", "sess-1"), &pb.CliAuthorizeReq{CodeChallenge: pkceChallenge(validVerifier()), ClientId: client, RedirectUri: redirect})
		return err
	}
	if err := ask("", cliLoopback); status.Code(err) != codes.Unauthenticated {
		t.Errorf("a loopback redirect: %v", err)
	}
	if err := ask("web", "https://app.example.com/cb"); err != nil {
		t.Errorf("a registered client: %v", err)
	}
}

// A verifier too short to match anything is still a replay when the code was
// redeemed before, and spends no live code.
func TestCliToken_AReplayWithoutAVerifierEndsTheSession(t *testing.T) {
	m := newCliMock()
	h := newCliHandler(m)
	req := cliApprove(t, h, cliLoopback)
	short := &pb.CliTokenReq{Code: req.GetCode(), CodeVerifier: "short"}
	if _, err := h.CliToken(mintCtx(), short); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a short verifier on a live code = %v", err)
	}
	got, err := h.CliToken(mintCtx(), req)
	if err != nil {
		t.Fatalf("the short verifier spent the live code: %v", err)
	}
	if _, err := h.CliToken(mintCtx(), short); status.Code(err) != codes.Unauthenticated {
		t.Errorf("the replay = %v, want the opaque refusal", err)
	}
	if !slices.Equal(m.revoked, []string{sha256Hex(got.GetToken())}) {
		t.Errorf("revoked %v, want the session the code minted", m.revoked)
	}
}

package handlers

import (
	"os"
	"strings"
	"testing"
)

// An invitation is spent once and only while it lasts: every statement that
// finds one by its token (or the caller's address) to show or accept it
// refuses a row accepted, closed or expired. Acceptance — through the link
// and from the caller's own list alike — claims through
// ConsumeOrgInviteByToken, whose WHERE is the only guard for a role without
// the invitation RPCs, so dropping any of the three conditions lets a spent,
// revoked or lapsed link in. The live proof (the platform's auth-proof) runs
// each case against PostgreSQL; this fails at the source when a condition
// leaves.
func TestEveryInviteClaimRefusesAnEndedInvitation(t *testing.T) {
	protos := authProtos(t)
	mutations := rpcBodies(dqlText(protos["mutations/auth_mutation.proto"]))
	queries := rpcBodies(dqlText(protos["queries/auth_query.proto"]))
	guards := []string{"accepted_at IS NULL", "closed_at IS NULL", "expires_at > NOW()"}
	for name, body := range map[string]string{
		"ConsumeOrgInviteByToken":     mutations["ConsumeOrgInviteByToken"],
		"BindOpenOrgInvite":           mutations["BindOpenOrgInvite"],
		"GetPendingOrgInviteByToken":  queries["GetPendingOrgInviteByToken"],
		"GetPendingOrgInviteForEmail": queries["GetPendingOrgInviteForEmail"],
	} {
		if body == "" {
			t.Errorf("%s: statement not found", name)
			continue
		}
		for _, g := range guards {
			if !strings.Contains(body, g) {
				t.Errorf("%s does not refuse an invitation that is not %q:\n%s", name, g, body)
			}
		}
	}
	if !strings.Contains(mutations["ConsumeOrgInviteByToken"], "SET accepted_at = NOW()") {
		t.Error("ConsumeOrgInviteByToken no longer stamps accepted_at: the single-use guard reads that column")
	}
	// Both acceptance paths claim through that one statement.
	for _, f := range []string{"org_invite.go", "org_invite_from_list.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "h.Mutation.ConsumeOrgInviteByToken(") {
			t.Errorf("%s accepts without ConsumeOrgInviteByToken: its guard no longer covers that path", f)
		}
	}
}

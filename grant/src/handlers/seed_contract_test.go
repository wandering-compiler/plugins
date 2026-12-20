package handlers

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	pb "github.com/wandering-compiler/plugins/grant/gen/pb"
)

// A project seeds an approved envelope by fixture with the values the plugin's
// own statements write and read (SPEC.md, "Seeding an approved envelope"):
// status 'approved' and approved_slot 'approved', the previous approved one
// 'superseded' with approved_slot NULL. The constants are that contract; the
// statements must use exactly them, or a seeded envelope stops being read
// publicly — or two approved versions of one organization pass the index.
//
// The same values are the states of Envelope.status's state machine and the
// value names of EnvelopeStatus, which the column stores by name.
func TestEnvelopeStatementsUseTheContractValues(t *testing.T) {
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "proto", rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	mutations, queries, models := read("mutations/grant_mutation.proto"), read("queries/grant_query.proto"), read("types/models.proto")
	// Each literal in the form only its own statement uses: the insert's SET
	// list, the decisions' SET lists.
	for _, want := range []string{
		"\"status = '" + StatusProposed + "', \"",
		"SET status = '" + StatusApproved + "', approved_slot = '" + ApprovedSlot + "'",
		"SET status = '" + StatusSuperseded + "', approved_slot = NULL WHERE org_id = :target.org_id AND status = '" + StatusApproved + "'",
		"SET status = '" + StatusRejected + "'",
	} {
		if !strings.Contains(mutations, want) {
			t.Errorf("grant_mutation.proto has no %q — the seeding contract and the statements disagree", want)
		}
	}
	// The source state of a decision is the state machine's to guard, not a
	// hand-written conjunct: a statement guarding it itself would answer a
	// decided envelope as NOT_FOUND again instead of TRANSITION_NOT_ALLOWED.
	// And no request names the decider — storage stamps the caller.
	for _, banned := range []string{"AND status = '" + StatusProposed + "'", ":decided_by", "ENVELOPE_NOT_PENDING"} {
		if strings.Contains(mutations, banned) {
			t.Errorf("grant_mutation.proto still has %q — the transition contract replaces it", banned)
		}
	}
	// The decisions declare the transitions they perform.
	for _, want := range []string{
		`option (w17.contract) = { transitions: ["Envelope.approve", "Envelope.supersede"] };`,
		`option (w17.contract) = { transitions: ["Envelope.reject"] };`,
	} {
		if !strings.Contains(mutations, want) {
			t.Errorf("grant_mutation.proto has no %q", want)
		}
	}
	// The stored values are EnvelopeStatus's value names (a string carrier
	// stores the NAME), so the enum must spell exactly the contract values —
	// rows written before the enum, and fixtures, hold them.
	enum := regexp.MustCompile(`(?s)enum EnvelopeStatus \{(.*?)\}`).FindStringSubmatch(models)
	if enum == nil {
		t.Fatal("models.proto has no enum EnvelopeStatus")
	}
	for i, v := range []string{StatusProposed, StatusApproved, StatusRejected, StatusSuperseded} {
		if !regexp.MustCompile(`\b` + v + `\s*=\s*` + strconv.Itoa(i+1) + `;`).MatchString(enum[1]) {
			t.Errorf("EnvelopeStatus has no %s = %d — the stored values and the enum disagree", v, i+1)
		}
	}
	if !regexp.MustCompile(`string status\s*=\s*3\s*\[\s*\(w17\.field\)\s*=\s*\{\s*type:\s*ENUM,\s*choices:\s*"w17\.contrib\.grant\.EnvelopeStatus"\s*\}`).MatchString(models) {
		t.Error("Envelope.status is not a string-carrier ENUM over EnvelopeStatus")
	}
	for _, want := range []string{
		`initial: ["` + StatusProposed + `"]`,
		`{ name: "approve",   from: ["` + StatusProposed + `"], to: "` + StatusApproved + `",   actor: { stamp: "decided_by" } }`,
		`{ name: "reject",    from: ["` + StatusProposed + `"], to: "` + StatusRejected + `",   actor: { stamp: "decided_by" } }`,
		`{ name: "supersede", from: ["` + StatusApproved + `"], to: "` + StatusSuperseded + `" }`,
		`terminal: ["` + StatusRejected + `", "` + StatusSuperseded + `"]`,
		`no_delete: true`,
	} {
		if !strings.Contains(models, want) {
			t.Errorf("Envelope.status's state machine has no %s", want)
		}
	}
	for _, want := range []string{
		"e.status = '" + StatusApproved + "'\"",
		"e.status = '" + StatusProposed + "' ORDER BY",
	} {
		if !strings.Contains(queries, want) {
			t.Errorf("grant_query.proto has no %q — the seeding contract and the reads disagree", want)
		}
	}
	// The one-per-organization half of the contract is the index, and a
	// seeded slot value has to fit its column.
	if !strings.Contains(models, `{ unique: true, fields: [{ name: "org_id" }, { name: "approved_slot" }] }`) {
		t.Error("models.proto has no unique (org_id, approved_slot) index — a seeded approved envelope is no longer held to one per organization")
	}
	// Field alignment is cosmetic: match the declaration, not its padding.
	slot := regexp.MustCompile(`string\s+approved_slot\s*=\s*\d+\s*\[\(w17\.field\)\s*=\s*\{\s*type:\s*CHAR,\s*max_len:\s*(\d+),\s*null:\s*true\s*\}\]`).FindStringSubmatch(models)
	if slot == nil {
		t.Fatal("models.proto has no nullable CHAR approved_slot")
	}
	if n, _ := strconv.Atoi(slot[1]); len(ApprovedSlot) > n {
		t.Errorf("approved_slot is CHAR(%d), too short for %q", n, ApprovedSlot)
	}
}

// The public read holds an approved envelope to the proposal's rules field by
// field: a seeded row is checked nowhere else, and what it serves reaches the
// consent, invitation and sign-in pages. A field that breaks a rule is left
// out; the envelope and its good fields stay.
func TestGetOrgEnvelope_LeavesOutAFieldThatBreaksTheRules(t *testing.T) {
	got := publicFields(&pb.EnvelopeFields{
		DisplayName:  "Acme",
		LogoLightUrl: "https://acme.example/logo.svg",
		WebsiteUrl:   "javascript:alert(1)",
		SupportUrl:   "http://evil.example/help",
		PrivacyUrl:   "https://user:pw@acme.example/privacy",
		AccentColor:  "red",
		VerifiedHost: "ACME.example",
		OperatedBy:   "Acme Ltd",
	})
	if got.GetDisplayName() != "Acme" || got.GetLogoLightUrl() != "https://acme.example/logo.svg" || got.GetOperatedBy() != "Acme Ltd" {
		t.Errorf("a good field was dropped: %+v", got)
	}
	for name, v := range map[string]string{
		"website_url": got.GetWebsiteUrl(), "support_url": got.GetSupportUrl(), "privacy_url": got.GetPrivacyUrl(),
		"accent_color": got.GetAccentColor(), "verified_host": got.GetVerifiedHost(),
	} {
		if v != "" {
			t.Errorf("%s breaks the rules and was served: %q", name, v)
		}
	}
}

// An approved row without a name (a fixture that left display_name blank —
// a proposal can never be) is no envelope: the public read answers found =
// false, so a page renders neutrally instead of a nameless co-brand.
func TestGetOrgEnvelope_ANamelessApprovedRowIsNotFound(t *testing.T) {
	for _, name := range []string{"", "   "} {
		s := &store{envelopes: []*pb.EnvelopeRow{{Id: "env-a", OrgId: "org-acme", Status: StatusApproved, DisplayName: name, WebsiteUrl: "https://acme.example"}}}
		h := &GrantServiceHandler{Query: s, Mutation: s}
		got, err := h.GetOrgEnvelope(context.Background(), &pb.GetOrgEnvelopeReq{OrgId: "org-acme"})
		if err != nil {
			t.Fatal(err)
		}
		if got.GetFound() || got.GetFields() != nil || got.GetOrgId() != "org-acme" {
			t.Errorf("display_name %q: served %+v, want found = false and no fields", name, got)
		}
	}
}

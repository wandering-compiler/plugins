// Package handlers holds the grant plugin's business logic: GrantService
// over the GrantQuery / GrantMutation storage primitives.
package handlers

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wandering-compiler/sdk/go/core/grpcerr"
	"github.com/wandering-compiler/sdk/go/lib/acllock"

	pb "github.com/wandering-compiler/plugins/grant/gen/pb"
)

// The values Envelope.status takes, and Envelope.approved_slot on an
// organization's one approved version. The VALUES are a public contract, not
// only this file's: a project seeding an approved envelope by fixture writes
// them (SPEC.md, "Seeding an approved envelope") — it cannot import these
// names — and the statements in grant_mutation.proto and grant_query.proto use
// them as literals. They are also the value names of EnvelopeStatus, the enum
// Envelope.status stores by name (types/models.proto), and the states of its
// state machine. TestEnvelopeStatementsUseTheContractValues holds all of them
// together.
const (
	StatusProposed   = "proposed"
	StatusApproved   = "approved"
	StatusRejected   = "rejected"
	StatusSuperseded = "superseded"
	// ApprovedSlot is approved_slot on the approved version; NULL on every
	// other, so the unique (org_id, approved_slot) index admits one approved
	// version per organization.
	ApprovedSlot = "approved"
)

// GrantServiceHandler implements pb.GrantServiceServer.
type GrantServiceHandler struct {
	Query    pb.GrantQueryClient
	Mutation pb.GrantMutationClient
	// Lock is the deployed ACL lock: the backoffice's methods must be in it
	// (realmOnly), or nobody may call them.
	Lock *acllock.Lock
}

var (
	accentRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

// checkFields refuses an envelope the pages could not render safely: a link
// that is not absolute https (or http on localhost), a colour that is not
// #rrggbb, a host that is not a lower-case DNS name.
func checkFields(ctx context.Context, f *pb.EnvelopeFields) error {
	if strings.TrimSpace(f.GetDisplayName()) == "" {
		return invalid(ctx, "display_name", "an envelope names the organization", MsgEnvelopeNameRequired)
	}
	for field, v := range map[string]string{
		"logo_light_url": f.GetLogoLightUrl(), "logo_dark_url": f.GetLogoDarkUrl(),
		"website_url": f.GetWebsiteUrl(), "support_url": f.GetSupportUrl(),
		"privacy_url": f.GetPrivacyUrl(), "terms_url": f.GetTermsUrl(),
	} {
		if v != "" && !safeURL(v) {
			return invalid(ctx, field, "a link is an absolute https:// URL (http:// only for localhost)", MsgEnvelopeLinkInvalid)
		}
	}
	if c := f.GetAccentColor(); c != "" && !accentRE.MatchString(c) {
		return invalid(ctx, "accent_color", "a colour is #rrggbb", MsgEnvelopeColorInvalid)
	}
	if h := f.GetVerifiedHost(); h != "" && !hostRE.MatchString(h) {
		return invalid(ctx, "verified_host", "a host is a lower-case DNS name", MsgEnvelopeHostInvalid)
	}
	return nil
}

func safeURL(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1"
	}
	return false
}

// beforeAnyWrite marks an UNAVAILABLE answered before the call wrote
// anything (a read) as replay-safe (grpcerr.ReplaySafe): a w17 client then
// sends the call again, which it does not do for a handler's UNAVAILABLE
// otherwise — one a write answered may follow the write. Any other error is
// returned as it is.
func beforeAnyWrite(err error) error {
	if status.Code(err) == codes.Unavailable {
		return grpcerr.ReplaySafe(err)
	}
	return err
}

// invalid refuses one field of a proposed envelope: the operator's copy names
// the field and the rule, the person gets msgid.
func invalid(ctx context.Context, field, why, msgid string) error {
	return grpcerr.User(ctx, codes.InvalidArgument, CodeEnvelopeFieldInvalid, msgid, grpcerr.WithDev(fmt.Sprintf("grant: %s: %s", field, why)))
}

// ProposeEnvelope writes a new proposed version for the organization the
// caller acts in. It is shown nowhere until the backoffice approves it, and
// refused while another proposal of the organization waits.
func (h *GrantServiceHandler) ProposeEnvelope(ctx context.Context, req *pb.ProposeEnvelopeReq) (*pb.EnvelopeVersion, error) {
	caller, orgID, err := inOrg(ctx)
	if err != nil {
		return nil, err
	}
	f := req.GetFields()
	if f == nil {
		f = &pb.EnvelopeFields{}
	}
	if err := checkFields(ctx, f); err != nil {
		return nil, err
	}
	// One proposal per organization waits at a time. Without it a member
	// proposing in a loop grew the backoffice's list, and the table (nothing
	// is deleted), without bound. Read, then written: two proposals racing
	// for one organization can both land (SPEC.md, Gaps).
	if _, err := h.Query.GetPendingEnvelope(ctx, &pb.GetPendingEnvelopeReq{OrgId: orgID}); err == nil {
		return nil, grpcerr.User(ctx, codes.FailedPrecondition, CodeProposalPending, MsgProposalPending, grpcerr.WithDev("grant: a proposal of this organization is already waiting for a decision; propose again once it is decided"))
	} else if status.Code(err) != codes.NotFound {
		return nil, beforeAnyWrite(err)
	}
	resp, err := h.Mutation.InsertEnvelope(ctx, &pb.InsertEnvelopeReq{
		OrgId: orgID, ProposedBy: caller,
		DisplayName: f.GetDisplayName(), LogoLightUrl: f.GetLogoLightUrl(), LogoDarkUrl: f.GetLogoDarkUrl(),
		VerifiedHost: f.GetVerifiedHost(), WebsiteUrl: f.GetWebsiteUrl(), SupportUrl: f.GetSupportUrl(),
		PrivacyUrl: f.GetPrivacyUrl(), TermsUrl: f.GetTermsUrl(), AccentColor: f.GetAccentColor(),
		DefaultLanguage: f.GetDefaultLanguage(), OperatedBy: f.GetOperatedBy(),
	})
	if err != nil {
		return nil, err
	}
	return &pb.EnvelopeVersion{Id: resp.GetId(), OrgId: orgID, Status: StatusProposed, Fields: f}, nil
}

// GetMyEnvelopes is the caller's organization's newest 100 versions, newest
// first: what is shown, what waits, what was refused and why.
func (h *GrantServiceHandler) GetMyEnvelopes(ctx context.Context, _ *pb.GetMyEnvelopesReq) (*pb.EnvelopeVersionsResp, error) {
	_, orgID, err := inOrg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := h.Query.ListOrgEnvelopes(ctx, &pb.ListOrgEnvelopesReq{OrgId: orgID})
	if err != nil && status.Code(err) != codes.NotFound {
		return nil, beforeAnyWrite(err)
	}
	return versions(rows.GetEnvelopes()), nil
}

// ListEnvelopeProposals is what waits for the backoffice: the oldest 200,
// oldest first.
func (h *GrantServiceHandler) ListEnvelopeProposals(ctx context.Context, _ *pb.ListEnvelopeProposalsReq) (*pb.EnvelopeVersionsResp, error) {
	if _, err := h.realmOnly(ctx, "ListEnvelopeProposals"); err != nil {
		return nil, err
	}
	rows, err := h.Query.ListPendingEnvelopes(ctx, &pb.ListPendingEnvelopesReq{})
	if err != nil && status.Code(err) != codes.NotFound {
		return nil, beforeAnyWrite(err)
	}
	return versions(rows.GetEnvelopes()), nil
}

// ApproveEnvelope makes a proposal the organization's shown envelope,
// superseding the previous one.
//
// The envelope's lifecycle is the storage contract's (Envelope.status in
// types/models.proto): storage refuses an envelope that is not proposed
// (FailedPrecondition, TRANSITION_NOT_ALLOWED) and an id that names none
// (NotFound), and writes the caller as decided_by itself — the request has no
// decider to name. Those refusals pass through as storage answers them.
func (h *GrantServiceHandler) ApproveEnvelope(ctx context.Context, req *pb.ApproveEnvelopeReq) (*pb.EnvelopeVersion, error) {
	if _, err := h.realmOnly(ctx, "ApproveEnvelope"); err != nil {
		return nil, err
	}
	resp, err := h.Mutation.ApproveEnvelopeRow(ctx, &pb.ApproveEnvelopeRowReq{Id: req.GetId()})
	if isUniqueConflict(err) {
		// Another version of the organization was approved at the same moment.
		return nil, grpcerr.User(ctx, codes.Aborted, CodeApprovedConcurrently, MsgApprovedConcurrently, grpcerr.WithDev("grant: another version of this organization's envelope was approved at the same time — reload and decide again"))
	}
	if err != nil {
		return nil, err
	}
	return decidedVersion(resp), nil
}

// RejectEnvelope refuses a proposal, with a note for the organization. As
// for ApproveEnvelope, the source state and the decider are storage's.
func (h *GrantServiceHandler) RejectEnvelope(ctx context.Context, req *pb.RejectEnvelopeReq) (*pb.EnvelopeVersion, error) {
	if _, err := h.realmOnly(ctx, "RejectEnvelope"); err != nil {
		return nil, err
	}
	resp, err := h.Mutation.RejectEnvelopeRow(ctx, &pb.RejectEnvelopeRowReq{Id: req.GetId(), DecisionNote: req.GetNote()})
	if err != nil {
		return nil, err
	}
	return decidedVersion(resp), nil
}

// decidedVersion is the version a decision wrote, as its RETURNING read it:
// the whole of it, so the backoffice shows what it decided without listing
// again.
func decidedVersion(d *pb.DecidedEnvelope) *pb.EnvelopeVersion {
	return &pb.EnvelopeVersion{
		Id: d.GetId(), OrgId: d.GetOrgId(), Status: d.GetStatus(),
		Fields: &pb.EnvelopeFields{
			DisplayName: d.GetDisplayName(), LogoLightUrl: d.GetLogoLightUrl(), LogoDarkUrl: d.GetLogoDarkUrl(),
			VerifiedHost: d.GetVerifiedHost(), WebsiteUrl: d.GetWebsiteUrl(), SupportUrl: d.GetSupportUrl(),
			PrivacyUrl: d.GetPrivacyUrl(), TermsUrl: d.GetTermsUrl(), AccentColor: d.GetAccentColor(),
			DefaultLanguage: d.GetDefaultLanguage(), OperatedBy: d.GetOperatedBy(),
		},
		ProposedAt: d.GetProposedAt(), DecidedAt: d.GetDecidedAt(), DecisionNote: d.GetDecisionNote(),
	}
}

// GetOrgEnvelope is an organization's APPROVED envelope; found = false when
// it has none, and a page then renders neutrally.
func (h *GrantServiceHandler) GetOrgEnvelope(ctx context.Context, req *pb.GetOrgEnvelopeReq) (*pb.PublicEnvelope, error) {
	return h.approved(ctx, req.GetOrgId())
}

func (h *GrantServiceHandler) approved(ctx context.Context, orgID string) (*pb.PublicEnvelope, error) {
	e, err := h.Query.GetApprovedEnvelope(ctx, &pb.GetApprovedEnvelopeReq{OrgId: orgID})
	if status.Code(err) == codes.NotFound {
		return &pb.PublicEnvelope{OrgId: orgID}, nil
	}
	if err != nil {
		return nil, beforeAnyWrite(err)
	}
	// A proposal always names the organization (checkFields); a row seeded by
	// fixture may not. A nameless envelope is none: the page renders neutrally
	// rather than a co-brand with no name on it.
	if strings.TrimSpace(e.GetDisplayName()) == "" {
		return &pb.PublicEnvelope{OrgId: orgID}, nil
	}
	return &pb.PublicEnvelope{Found: true, OrgId: orgID, Fields: publicFields(fieldsOf(e))}, nil
}

// publicFields is what the public read serves of an approved envelope: every
// field that passes the proposal's check (checkFields), and nothing in place
// of one that does not. A proposal is checked when it is written, but a row a
// project seeds by fixture is not, and the read is what reaches the consent,
// invitation and sign-in pages — a `javascript:` link or a colour that is not
// one must not. Dropping the one field rather than the envelope keeps a
// version the backoffice approved under older, looser rules on the page.
func publicFields(f *pb.EnvelopeFields) *pb.EnvelopeFields {
	link := func(v string) string {
		if v != "" && !safeURL(v) {
			return ""
		}
		return v
	}
	f.LogoLightUrl, f.LogoDarkUrl = link(f.GetLogoLightUrl()), link(f.GetLogoDarkUrl())
	f.WebsiteUrl, f.SupportUrl = link(f.GetWebsiteUrl()), link(f.GetSupportUrl())
	f.PrivacyUrl, f.TermsUrl = link(f.GetPrivacyUrl()), link(f.GetTermsUrl())
	if c := f.GetAccentColor(); c != "" && !accentRE.MatchString(c) {
		f.AccentColor = ""
	}
	if h := f.GetVerifiedHost(); h != "" && !hostRE.MatchString(h) {
		f.VerifiedHost = ""
	}
	return f
}

func fieldsOf(e *pb.EnvelopeRow) *pb.EnvelopeFields {
	return &pb.EnvelopeFields{
		DisplayName: e.GetDisplayName(), LogoLightUrl: e.GetLogoLightUrl(), LogoDarkUrl: e.GetLogoDarkUrl(),
		VerifiedHost: e.GetVerifiedHost(), WebsiteUrl: e.GetWebsiteUrl(), SupportUrl: e.GetSupportUrl(),
		PrivacyUrl: e.GetPrivacyUrl(), TermsUrl: e.GetTermsUrl(), AccentColor: e.GetAccentColor(),
		DefaultLanguage: e.GetDefaultLanguage(), OperatedBy: e.GetOperatedBy(),
	}
}

func versions(rows []*pb.EnvelopeRow) *pb.EnvelopeVersionsResp {
	out := &pb.EnvelopeVersionsResp{}
	for _, e := range rows {
		out.Envelopes = append(out.Envelopes, &pb.EnvelopeVersion{
			Id: e.GetId(), OrgId: e.GetOrgId(), Status: e.GetStatus(), Fields: fieldsOf(e),
			ProposedAt: e.GetProposedAt(), DecidedAt: e.GetDecidedAt(), DecisionNote: e.GetDecisionNote(),
		})
	}
	return out
}

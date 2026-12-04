package handlers

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/wandering-compiler/sdk/go/lib/principal"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file implements the `org_invite` feature. Staged only when the
// activation enables it (plugin.yaml maps the feature to this file via
// go_files); the plugin author's own `go test` always compiles it.
//
// The shape, and why it is this one:
//
// An invitation names an EMAIL and an ORGANIZATION, never a user id. The
// sibling token tables (PasswordResetToken, EmailVerificationToken) hang
// off `user_id` because the person is already known; an invitation is the
// one flow where they may not exist yet. Anchoring on the address collapses
// "invite someone who has an account" and "invite someone who has to
// register" into ONE object with two endings, decided at acceptance — which
// is also the only correct time to decide it, since the invitee can go and
// register on their own between the two.
//
// Accepting writes BOTH halves in one transaction: the OrgMembership row
// AND the UserRole grant scoped to that org. A membership without the grant
// is a label with nothing behind it — the state this console was in before
// this feature existed, where the only way to give an invited person any
// permission was to edit the database by hand.

const defaultOrgInviteTTLHours = 24 * 7 // 7 days

// The sentence a person reads for this file's refusal. Mirrored into
// plugin.yaml by `make plugin-msgids-sync` (see errors.go).
//
//w17:msgid
const (
	MsgInviteAlreadyMember = "This person is already a member of the organization."
)

// CodeInviteAlreadyMember: InviteToOrg named an address whose account already
// holds a live membership of the organization (org_invite/no-invite-for-a-member).
const CodeInviteAlreadyMember = "INVITE_ALREADY_MEMBER"

// init installs the enforcing invite gate. The seam it replaces lives in
// auth_service.go and defaults to permissive; this file is staged only
// when the activation enables `org_invite`, so the enforcing version
// exists exactly when there are invitations to enforce.
//
// ⚠️ NOTHING REFERENCES THIS FUNCTION. A refactor that moves code out of
// this file can take the init() with it: helpers come back because the
// compiler demands them, but nothing demands an init, and removing one is
// always valid Go. Without it everything compiles, codegen stages it, the
// image builds, the deploy succeeds — and the deployment accepts an
// UNINVITED registration: HTTP 200, account created, with `invite_only` at
// its default or pinned explicitly in the env.
//
// The compiler cannot miss what nobody calls. If you move things out of
// this file, check that this survived — and note that the behavioural test
// in org_invite_gate_test.go fails exactly when it has not, because the
// permissive default returns nil for everything.
// checkEmailProofFloor refuses, at boot, a floor that would not be enforced:
// an unknown value (a typo), or one above `none` without `email_verification`,
// whose gate is then a no-op and admits every acceptance while the operator
// believes addresses are proved.
func checkEmailProofFloor(h *AuthServiceHandler) error {
	switch floor := strings.TrimSpace(strings.ToLower(h.EmailProofRequired)); floor {
	case "", emailProofNone:
		return nil
	case emailProofDerived, emailProofFull:
		if !emailProofEnforced {
			return fmt.Errorf("auth plugin: email_proof_required=%s needs the email_verification feature — without it no address proof exists to check, and every invitation would be accepted", floor)
		}
		return nil
	default:
		return fmt.Errorf("auth plugin: email_proof_required=%q is not one of none, derived, full", h.EmailProofRequired)
	}
}

// The sentence and code for withdrawing an invitation above the caller.
//
//w17:msgid
const MsgInviteAboveCaller = "This invitation offers a role with permissions you do not have, so you cannot withdraw it."

// CodeInviteAboveCaller is the code a client branches on for it.
const CodeInviteAboveCaller = "INVITE_ABOVE_CALLER"

func init() {
	configChecks = append(configChecks, checkEmailProofFloor)
	signupInviteGate = requirePendingInvite
	signupClaimInvite = claimOpenInvite
	erasers = append(erasers, eraseInviteAddress)
	orgRemovalCascades = append(orgRemovalCascades, closeInvitesOfOrg)
}

// closeInvitesOfOrg is org_invite's share of deleting an organization
// (RemoveOrganization): its pending invitations are closed, by the account
// deleting it, so none can be accepted into an organization that is gone. The
// rows stay. Every invitation statement also requires a live organization,
// for a deletion that did not come through RemoveOrganization.
func closeInvitesOfOrg(ctx context.Context, h *AuthServiceHandler, orgID, by string) error {
	_, err := h.Mutation.CloseOrgInvitesOfOrg(ctx, &pb.CloseOrgInvitesOfOrgReq{OrgId: orgID, ClosedBy: by})
	return err
}

// eraseInviteAddress is org_invite's eraser: the invitations addressed to the
// erased address lose it — email NULL, and a pending one ended
// (EraseOrgInviteAddress) — so none can be accepted and an accepted one keeps
// its record without the address. The rows stay.
//
// Invitations store the address normalised; an account's address may not be
// (an admin edit writes it as given), so it is normalised here before the
// comparison. Skipped when the account already holds its placeholder (a
// retried erasure): there is no old address left to look for.
func eraseInviteAddress(ctx context.Context, h *AuthServiceHandler, _, email, placeholder string) error {
	email = normalizeEmail(email)
	if email == "" || email == normalizeEmail(placeholder) {
		return nil
	}
	_, err := h.Mutation.EraseOrgInviteAddress(ctx, &pb.EraseOrgInviteAddressReq{Email: email, EmailKey: h.emailKeyFor(email)})
	return err
}

// claimOpenInvite binds an OPEN invitation to the address registering
// through its link. The link used to be only READ at registration, and
// acceptance (which spends it) comes later: until somebody accepted, one open
// link registered any number of accounts — under `invite_only`, a way to
// create accounts with nothing but a forwarded URL. Bound, the invitation
// admits that address and no other, and the account it belongs to accepts it
// as before.
//
// Two registrations racing on one link both passed the read-only gate; the
// bind decides between them. The update matches only while the invitation is
// still open, so the second matches nothing and reads back somebody else's
// address — and under `invite_only` it is refused, unless the address holds
// an invitation of its own (the gate's other path).
//
// A bound or unknown link is not claimed here; the gate already decided what
// it admits.
//
// The read-back goes to the query tier, which reads the POOL, not the
// registration's transaction (see signup.go). Inside SignUp's unit of work
// the bind is not committed yet, so a bind that took reads back as still
// OPEN — an empty address — and that is the bind's own success, not somebody
// else's: the UPDATE holds the row until the registration ends, so a
// competing bind either committed before ours ran (and ours matched nothing,
// reading back its address) or waits behind ours. Outside a transaction the
// bind is already committed and reads back as this address.
func claimOpenInvite(ctx context.Context, h *AuthServiceHandler, email, inviteToken string) error {
	if inviteToken == "" {
		return nil
	}
	tokenHash := sha256Hex(inviteToken)
	if _, err := h.Mutation.BindOpenOrgInvite(ctx, &pb.BindOpenOrgInviteReq{TokenHash: tokenHash, Email: email, EmailKey: h.emailKeyFor(email)}); err != nil {
		return err
	}
	if !h.InviteOnly {
		return nil // the invitation decides the org, not whether one may register
	}
	pending, err := h.Query.GetPendingOrgInviteByToken(ctx, &pb.GetPendingOrgInviteByTokenReq{TokenHash: tokenHash})
	switch {
	case err == nil && (pending.GetEmail() == "" || h.sameMailbox(pending.GetEmail(), email)):
		return nil
	case err != nil && status.Code(err) != codes.NotFound:
		return err
	}
	boundElsewhere := err == nil // found, and bound to another address
	resp, err := h.Query.ListPendingInvitesForEmail(ctx, &pb.ListPendingInvitesForEmailReq{Email: email, EmailKey: h.emailKeyFor(email)})
	if err != nil {
		return err
	}
	if len(resp.GetInvites()) == 0 {
		if boundElsewhere {
			// Said apart from "not invited": the person holds a real
			// invitation and registered with another address, which they
			// can fix. The invitation's address is not revealed.
			return errInviteOtherAddress
		}
		return errSignUpNotInvited
	}
	return nil
}

// requirePendingInvite refuses an address that holds no acceptable
// invitation, when the activation asked for invite-only registration.
//
// Reads h.InviteOnly at call time, not at install time: enabling
// `org_invite` gives an activation invitations, and must not by itself
// close a registration surface the operator left open. The two knobs are
// independent on purpose — invitations without invite_only means "anyone
// may register, and an invitation only decides which org they land in".
//
// Fail-CLOSED on a query error. The alternative admits everybody whenever
// the query tier is unreachable, which is the one moment nobody is
// watching the registration form.
//
// Expiry is the query's business (it selects pending, unaccepted, unexpired
// rows), so this gate does not re-derive it — two places deciding what
// "pending" means is how the two halves drift apart.
func requirePendingInvite(ctx context.Context, h *AuthServiceHandler, email, inviteToken string) error {
	if !h.InviteOnly {
		return nil
	}
	// An OPEN invitation names no address, so the address lookup below can never
	// find it — and `invite_only` defaults ON, which made path 1 unusable in the
	// default configuration until this branch existed. The token is the whole
	// authorisation there: holding the link IS the invitation.
	//
	// Read, not consumed. Acceptance is what spends a single-use invitation, and a
	// signup that fails after this point must leave the link usable.
	boundElsewhere := false
	if inviteToken != "" {
		pending, err := h.Query.GetPendingOrgInviteByToken(ctx, &pb.GetPendingOrgInviteByTokenReq{
			TokenHash: sha256Hex(inviteToken),
		})
		if err == nil {
			// A BOUND invitation's token still has to go to its own address — the
			// link being secret does not make it transferable to another mailbox.
			if invited := pending.GetEmail(); invited == "" || h.sameMailbox(invited, email) {
				return nil
			}
			boundElsewhere = true
		} else if status.Code(err) != codes.NotFound {
			// Fail-CLOSED on a real query failure, for the reason below: the
			// alternative admits everybody exactly when nobody is watching.
			return err
		}
		// A token that matched nothing falls through to the address check rather
		// than refusing here, so a stale link plus a legitimately invited address
		// still registers — and the refusal, when it comes, is the same one for
		// both causes.
	}
	resp, err := h.Query.ListPendingInvitesForEmail(ctx, &pb.ListPendingInvitesForEmailReq{Email: email, EmailKey: h.emailKeyFor(email)})
	if err != nil {
		return err
	}
	if len(resp.GetInvites()) == 0 {
		if boundElsewhere {
			return errInviteOtherAddress
		}
		return errSignUpNotInvited
	}
	return nil
}

// Every refusal in this file is a gRPC STATUS, never a bare error: the
// gateway maps an unclassified error to INTERNAL, and the caller then
// reads a 500 "internal error" instead of the sentence explaining what
// to do about it.
//
// errInviteInvalid is the opaque answer to every failed acceptance:
// unknown id, expired, already accepted, or addressed to somebody else.
// One message for four causes on purpose — an invite id is guessable and
// telling a guesser WHICH of the four they hit turns this into an oracle
// that reports whether an address has been invited somewhere.
var errInviteInvalid = status.Error(codes.NotFound,
	"invitation invalid, expired, already accepted, or addressed to another account")

// inviteInvalid is errInviteInvalid with the person's sentence — the same one
// for all four causes, for the reason above.
func inviteInvalid(ctx context.Context) error {
	return refuseAs(ctx, codes.NotFound, errInviteInvalid, CodeInviteInvalid, "", MsgInviteInvalid, nil)
}

func (h *AuthServiceHandler) orgInviteTTL() time.Duration {
	if h.OrgInviteTTLHours > 0 {
		return time.Duration(h.OrgInviteTTLHours) * time.Hour
	}
	return defaultOrgInviteTTLHours * time.Hour
}

// callerEmail resolves the authenticated principal's address. Invitations
// are keyed on it, so this is what decides which ones the caller may see
// and accept — and it comes from the user row the principal resolves to,
// never from anything the request carried.
func (h *AuthServiceHandler) callerEmail(ctx context.Context, userID string) (string, error) {
	got, err := h.Query.GetUserById(ctx, &pb.GetUserByIdReq{UserId: userID})
	if err != nil {
		return "", err
	}
	return normalizeEmail(got.GetUser().GetEmail()), nil
}

// ListAssignableRoles returns the roles an invitation in this org may name.
//
// Reads the same catalogue roleIDByName validates against — literally the
// same function — so the choices a caller is offered and the values that
// will be accepted cannot disagree. That is the whole reason this exists
// rather than a list written down in a UI: a hardcoded picker would keep
// offering a role the day it is renamed.
//
// ORG-SCOPED ONLY. A realm role reaches every organization, so it is not an
// org admin's to hand out; filtering here rather than in the caller means a
// second caller cannot forget to.
func (h *AuthServiceHandler) ListAssignableRoles(ctx context.Context, req *pb.ListAssignableRolesReq) (_ *pb.ListAssignableRolesResp, err error) {
	defer markReplaySafe(&err)
	if err := refuseOtherOrg(ctx, req.GetOrg()); err != nil {
		return nil, err
	}
	// ListOrgScopedRoles, not ListRoles: the org-scoped read FILTERS on
	// `org_scoped` in SQL (and, under org_roles, keeps only this
	// organization's own roles beside the shared ones), where the shared
	// catalogue is paged and only projects the column. Filtering in Go
	// once ran on a field the query did not fill and silently returned an
	// EMPTY list, which is how this was found.
	// No active organization (a direct call): the shared catalogue, no
	// organization's own roles.
	orgID, _ := principal.Scope(ctx, "org_id")
	roles, err := h.assignableRoles(ctx, orgID)
	if err != nil {
		return nil, err
	}
	// Narrowed to the caller's ceiling with the function InviteToOrg enforces,
	// so a role offered here is one the invitation will accept.
	grantable, err := h.grantableRoleIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := &pb.ListAssignableRolesResp{}
	for _, r := range roles {
		if !grantable[r.GetId()] {
			continue
		}
		out.Roles = append(out.Roles, &pb.AssignableRole{
			Name:        r.GetName(),
			Description: r.GetDescription(),
			DisplayName: r.GetDisplayName(),
		})
	}
	return out, nil
}

// metadataOrEmptyObject turns "the caller sent nothing" into the empty JSON
// object, because the column is JSON NOT NULL and ” is not a document.
//
// Only whitespace counts as nothing. Anything else is the consumer's document and
// is stored as given — including a value this plugin would not have chosen,
// because the column is theirs and nothing here reads it.
//
// As a JSON DOCUMENT, not as bytes: Postgres keeps the column as jsonb, so what
// comes back (list, acceptance) is the same value re-serialised — key order and
// whitespace are the database's. A consumer
// that compares or signs it must parse it, not compare strings.
func metadataOrEmptyObject(m string) string {
	if strings.TrimSpace(m) == "" {
		return "{}"
	}
	return m
}

// refuseInviteForMember refuses a bound invitation for an address whose
// account is already a LIVE member of the organization
// (org_invite/no-invite-for-a-member).
//
// Acceptance would refuse it anyway — the membership's unique index allows one
// live row per (user, org) — but only then, so the invitation used to be
// written, listed as pending and delivered, and could never be accepted. A
// consumer mirroring invitations into its own tables got a row for a person
// who was already there. The invariant belongs here, where the inviter can
// still act on it.
//
// The account is found the way sign-in finds it (GetUserByEmail on the
// normalised address); its membership here is GetOrgMember, the (user, org)
// point lookup over live rows only: a REMOVED member is not found and may be
// invited back (org_membership/removal-is-a-state). No account (NotFound) is
// the ordinary case of an invitation — the invitee registers later. An open
// invitation names no address, so there is nobody to look up.
//
// A membership that starts after this check (the person accepts another
// invitation meanwhile) is still refused at acceptance by the index; this
// closes the common case, not the race.
func (h *AuthServiceHandler) refuseInviteForMember(ctx context.Context, orgID, email string) error {
	if email == "" {
		return nil
	}
	u, err := h.Query.GetUserByEmail(ctx, h.userByEmailReq(email))
	if status.Code(err) == codes.NotFound {
		return nil
	}
	if err != nil {
		return err
	}
	userID := u.GetUser().GetId()
	if userID == "" {
		return nil
	}
	member, err := h.Query.GetOrgMember(ctx, &pb.GetOrgMemberReq{UserId: userID, OrgId: orgID})
	if err != nil && status.Code(err) != codes.NotFound {
		return err
	}
	if member.GetUserId() != "" {
		// The address stays out of the developer message: it is logged, and the
		// inviter already holds it.
		return refusal(ctx, codes.AlreadyExists,
			"org_invite: the invited address belongs to a live member of organization "+orgID,
			CodeInviteAlreadyMember, "email", MsgInviteAlreadyMember, nil)
	}
	return nil
}

// InviteToOrg records an invitation for an address to join the caller's
// active organization with a named role.
// kindOfInvite / kindOfClaim carry an invitation's membership kind into the
// rows it writes; set by membership_kinds.go, nil without it.
var (
	// kindOfInvite checks the invitation's kind and returns what writes it onto
	// the create request (the field exists only with membership_kinds).
	kindOfInvite func(ctx context.Context, h *AuthServiceHandler, inviterID, orgID string, req *pb.InviteToOrgReq) (func(*pb.CreateOrgInviteReq), error)
	kindOfClaim  func(claimed *pb.ConsumeOrgInviteByTokenResp, add *pb.AddOrgMembershipReq)
)

// refuseAccountInvite refuses an invitation of an existing account
// (InviteToOrgReq.user_id) made through InviteToOrg: only the backoffice
// invites an account (InviteToOrgAdmin). Set by org_invite_backoffice.go, nil
// without backoffice_invites — where the field does not exist.
var refuseAccountInvite func(ctx context.Context, req *pb.InviteToOrgReq) error

// inviteAcceptFromListStaged is set by org_invite_from_list.go's init: an
// invitation bound to an address can be accepted from its owner's own list,
// without the link (backoffice_invite_hide_account_link reads it).
var inviteAcceptFromListStaged bool

// inviteProductRoles carries the products' roles an invitation gives into
// the rows it writes and the summaries it shows (product_roles_invite.go);
// nil without product_roles.
var inviteProductRoles *inviteProductRoleHooks

type inviteProductRoleHooks struct {
	// check holds the roles to the inviter's ceiling and the organization's
	// plan, and returns what writes them onto the create request.
	check func(ctx context.Context, h *AuthServiceHandler, inviterID, orgID string, req *pb.InviteToOrgReq) (func(*pb.CreateOrgInviteReq), error)
	// verify holds them to the catalogue and the plan again at acceptance,
	// before anything of the acceptance is written.
	verify func(txCtx context.Context, h *AuthServiceHandler, orgID string, claimed *pb.ConsumeOrgInviteByTokenResp) error
	// grant writes them for the accepting member, in the acceptance's
	// transaction, and reports them on the response.
	grant   func(txCtx context.Context, h *AuthServiceHandler, userID, orgID string, claimed *pb.ConsumeOrgInviteByTokenResp, resp *pb.AcceptOrgInviteResp) error
	summary func(row *pb.OrgInvite, out *pb.OrgInviteSummary)
	mine    func(row *pb.PendingInviteRow, out *pb.MyInvite)
}

func (h *AuthServiceHandler) InviteToOrg(ctx context.Context, req *pb.InviteToOrgReq) (*pb.InviteToOrgResp, error) {
	if resp, done, err := underOrgLock(ctx, h, scopeOrg(ctx), req, h.InviteToOrg); done {
		return resp, err
	}
	if err := refuseOtherOrg(ctx, req.GetOrg()); err != nil {
		return nil, err
	}
	inviter, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	if refuseAccountInvite != nil {
		if err := refuseAccountInvite(ctx, req); err != nil {
			return nil, err
		}
	}
	orgID, err := activeOrgID(ctx)
	if err != nil {
		return nil, err
	}
	return h.inviteInto(ctx, orgID, inviter, req)
}

// inviteInto is an invitation into orgID by inviter, under orgID's lock: the
// role ceiling, the kind and the products' roles held to the inviter, then the
// row and the link.
func (h *AuthServiceHandler) inviteInto(ctx context.Context, orgID, inviter string, req *pb.InviteToOrgReq) (*pb.InviteToOrgResp, error) {
	// Normalized here, once, and stored normalized: SignIn lower-cases the
	// address it looks up, so an invitation stored as typed would never
	// match the account that arrives to accept it.
	// An EMPTY address is a real request now: the invitation is OPEN and whoever
	// holds the link picks their own. Bound (non-empty) is the corporate case —
	// this address and no other — and the only one that can derive a verified
	// address later, because only there does "the invitation named it" say
	// anything about what the registrant types.
	email := normalizeEmail(req.GetEmail())
	roleID, err := h.roleIDByName(ctx, orgID, req.GetRole())
	if err != nil {
		return nil, err
	}
	// Not above the inviter. Checked here, when the inviter is the caller —
	// the accept path runs as the invitee, whose permissions say nothing about
	// what the inviter was allowed to hand out.
	snapshot, err := h.checkMayGrantRole(ctx, roleID)
	if err != nil {
		return nil, err
	}
	// The invitation's kind (membership_kinds), held to what the inviter may
	// invite — before anything is written, so a refused request changes
	// nothing.
	var writeKind func(*pb.CreateOrgInviteReq)
	if kindOfInvite != nil {
		if writeKind, err = kindOfInvite(ctx, h, inviter, orgID, req); err != nil {
			return nil, err
		}
	}
	// The products' roles it gives (product_roles), held to what the inviter
	// holds and to the organization's plan.
	var writeProductRoles func(*pb.CreateOrgInviteReq)
	if inviteProductRoles != nil {
		if writeProductRoles, err = inviteProductRoles.check(ctx, h, inviter, orgID, req); err != nil {
			return nil, err
		}
	}
	if err := h.refuseInviteForMember(ctx, orgID, email); err != nil {
		return nil, err
	}
	// The link's secret. Minted here, stored hashed, returned once — the same
	// three steps a password reset takes, and for the same reason: a stored
	// plaintext is a stored credential.
	token, err := randomURLToken()
	if err != nil {
		return nil, err
	}

	// Release a lapsed invitation for this address before writing a new one:
	// it is closed (closed_at), not deleted, and stays as the record.
	//
	// The pending-invite index cannot exclude expired rows — a partial index
	// predicate has to be IMMUTABLE and `NOW()` is not — so an invitation that
	// ran out still holds (org, email), and the re-invite fails on a unique
	// violation that reads like a race between two inviters. It is not one:
	// the blocker is a dead row the inviter can see in their own list and
	// cannot get past.
	//
	// NOT_FOUND here is the ORDINARY answer: nothing had lapsed. Treating it
	// as a failure would refuse every first invitation to an address — a
	// RETURNING statement reports "no row" as an error, not as an empty
	// response.
	//
	// Only for a BOUND invitation. An open one stores NULL, which the unique
	// index never compares, so nothing can block it — and the clear's own
	// request requires the address, so calling it with "" would refuse every
	// open invitation with REQUIRED_VIOLATION before it was written.
	if email != "" {
		if _, cerr := h.Mutation.CloseExpiredOrgInvite(ctx, &pb.CloseExpiredOrgInviteReq{
			OrgId: orgID,
			Email: email,
		}); cerr != nil && status.Code(cerr) != codes.NotFound {
			return nil, cerr
		}
		// And the mailbox's slot (email_aliases): a lapsed invitation to an
		// alias of this address holds the second pending index the same way.
		if key := h.emailKeyFor(email); key != "" {
			if _, cerr := h.Mutation.CloseExpiredOrgInviteOfMailbox(ctx, &pb.CloseExpiredOrgInviteOfMailboxReq{
				OrgId:    orgID,
				EmailKey: key,
			}); cerr != nil {
				return nil, cerr
			}
		}
	}

	createReq := &pb.CreateOrgInviteReq{
		OrgId: orgID,
		Email: email,
		// The mailbox: the gates match an account on it, and the pending
		// index allows one invitation per (org, mailbox). "" for an open
		// invitation (no address), written NULL.
		EmailKey:  h.emailKeyFor(email),
		Role:      req.GetRole(),
		InvitedBy: inviter,
		ExpiresAt: timestamppb.New(time.Now().Add(h.orgInviteTTL())),
		TokenHash: sha256Hex(token),
		// Stored as given (as a JSON value — see metadataOrEmptyObject) and never
		// read here. The plugin has no opinion
		// about the shape; see OrgInvite.metadata for why that is what makes an
		// opaque column answerable without deciding the general plugin-model
		// question.
		//
		// The one thing it DOES decide: what "no metadata" is. The column is JSON
		// and NOT NULL, and the empty string is not a JSON document — so passing a
		// caller's omission straight through reached Postgres as '' and came back
		// as INVALID_ARGUMENT with code VALUE_OUT_OF_RANGE and an EMPTY field,
		// because that code is grpcerr's FALLBACK for a PG data exception and PG
		// reports neither the column nor the value (grpcerr/wrap.go:433). Measured
		// against production on rc.8: an invitation with no metadata was refused,
		// the same one with `{}` was not — so an optional field had silently become
		// required, and it refused in the one shape a client cannot act on.
		//
		// An absent opaque value is therefore the empty OBJECT, which is what it
		// means. Deliberately NOT a column default: a default is a schema change
		// bought to settle a decision that belongs here, in the only place that
		// knows the field is optional.
		Metadata: metadataOrEmptyObject(req.GetMetadata()),
		// What the ceiling checked — accept holds the grant to it.
		RoleSnapshot: snapshot,
	}
	if writeKind != nil {
		writeKind(createReq)
	}
	if writeProductRoles != nil {
		writeProductRoles(createReq)
	}
	created, err := h.Mutation.CreateOrgInvite(ctx, createReq)
	if err != nil {
		return nil, err
	}
	inv := created.GetInvite()
	summary := &pb.OrgInviteSummary{
		InviteId:  inv.GetId(),
		Email:     inv.GetEmail(),
		Role:      inv.GetRole(),
		ExpiresAt: inv.GetExpiresAt(),
		CreatedAt: inv.GetCreatedAt(),
		// Echoed from the WRITTEN row rather than from the request, so the
		// caller sees what was actually stored.
		Metadata: inv.GetMetadata(),
	}
	if inviteProductRoles != nil {
		inviteProductRoles.summary(inv, summary)
	}
	return &pb.InviteToOrgResp{
		Invite: summary,
		// Handed back ONCE. The row keeps only the hash, so there is no second
		// chance to read it and no list that can show it — the inviter is the
		// delivery channel and this is the moment they are holding the link.
		Token: token,
	}, nil
}

// ListOrgInvites returns the active organization's outstanding invitations.
func (h *AuthServiceHandler) ListOrgInvites(ctx context.Context, req *pb.ListOrgInvitesReq) (_ *pb.ListOrgInvitesResp, err error) {
	defer markReplaySafe(&err)
	if err := refuseOtherOrg(ctx, req.GetOrg()); err != nil {
		return nil, err
	}
	if _, err := callerUserID(ctx); err != nil {
		return nil, Unauthenticated(err)
	}
	orgID, err := activeOrgID(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := h.Query.ListOrgInvitesByOrg(ctx, &pb.ListOrgInvitesByOrgReq{OrgId: orgID})
	if err != nil {
		return nil, err
	}
	// Only the invitations whose role the caller could give: an invitation is
	// the offer of a role, and its address and metadata are the inviter's
	// business — a member below that role sees neither.
	may := h.inviteRoleCeiling(orgID)
	out := make([]*pb.OrgInviteSummary, 0, len(resp.GetInvites()))
	for _, i := range resp.GetInvites() {
		if ok, err := may(ctx, i.GetRole()); err != nil {
			return nil, err
		} else if !ok {
			continue
		}
		summary := &pb.OrgInviteSummary{
			InviteId:  i.GetId(),
			Email:     i.GetEmail(),
			Role:      i.GetRole(),
			ExpiresAt: i.GetExpiresAt(),
			CreatedAt: i.GetCreatedAt(),
			// So an admin screen can show WHAT each pending invitation is for.
			Metadata: i.GetMetadata(),
		}
		if inviteProductRoles != nil {
			inviteProductRoles.summary(i, summary)
		}
		out = append(out, summary)
	}
	return &pb.ListOrgInvitesResp{Invites: out}, nil
}

// RevokeOrgInvite withdraws a pending invitation of the active org.
func (h *AuthServiceHandler) RevokeOrgInvite(ctx context.Context, req *pb.RevokeOrgInviteReq) (*pb.RevokeOrgInviteResp, error) {
	if err := refuseOtherOrg(ctx, req.GetOrg()); err != nil {
		return nil, err
	}
	callerID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	orgID, err := activeOrgID(ctx)
	if err != nil {
		return nil, err
	}
	// Withdrawn only by someone who could have made it: the role it offers
	// must be within the caller's ceiling. An id this organization does not
	// hold falls through to the close, which matches nothing.
	pending, err := h.Query.ListOrgInvitesByOrg(ctx, &pb.ListOrgInvitesByOrgReq{OrgId: orgID})
	if err != nil {
		return nil, err
	}
	for _, i := range pending.GetInvites() {
		if i.GetId() != req.GetInviteId() {
			continue
		}
		if ok, err := h.inviteRoleCeiling(orgID)(ctx, i.GetRole()); err != nil {
			return nil, err
		} else if !ok {
			return nil, refusal(ctx, codes.PermissionDenied, "revoke org invite: the invitation offers a role above the caller's",
				CodeInviteAboveCaller, "invite_id", MsgInviteAboveCaller, nil)
		}
	}
	// org_id goes into the statement's WHERE, not just into a check here:
	// the close itself refuses an invitation belonging to another
	// organization, so guessing a uuid is not a way to revoke somebody
	// else's. The invitation is closed, not deleted: the row stays, with who
	// withdrew it.
	if _, err := h.Mutation.CloseOrgInvite(ctx, &pb.CloseOrgInviteReq{
		InviteId: req.GetInviteId(),
		OrgId:    orgID,
		ClosedBy: callerID,
	}); err != nil {
		return nil, err
	}
	return &pb.RevokeOrgInviteResp{}, nil
}

// ListMyInvites returns the invitations addressed to the CALLER, across
// every organization — the list a person sees in their own account.
func (h *AuthServiceHandler) ListMyInvites(ctx context.Context, _ *pb.ListMyInvitesReq) (_ *pb.ListMyInvitesResp, err error) {
	defer markReplaySafe(&err)
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	email, err := h.callerEmail(ctx, userID)
	if err != nil {
		return nil, err
	}
	resp, err := h.Query.ListPendingInvitesForEmail(ctx, &pb.ListPendingInvitesForEmailReq{Email: email, EmailKey: h.emailKeyFor(email)})
	if err != nil {
		return nil, err
	}
	out := make([]*pb.MyInvite, 0, len(resp.GetInvites()))
	for _, i := range resp.GetInvites() {
		mine := &pb.MyInvite{
			InviteId:  i.GetInviteId(),
			OrgSlug:   i.GetOrgSlug(),
			OrgName:   i.GetOrgName(),
			Role:      i.GetRole(),
			ExpiresAt: i.GetExpiresAt(),
		}
		if inviteProductRoles != nil {
			inviteProductRoles.mine(i, mine)
		}
		out = append(out, mine)
	}
	return &pb.ListMyInvitesResp{Invites: out}, nil
}

// AcceptOrgInvite joins the caller to the inviting organization.
//
// One distributed transaction over three writes, and all three have to
// land together: consuming the invitation without the membership loses the
// invitation, and the membership without the role grant produces a member
// who can do nothing and no screen to fix them from.
func (h *AuthServiceHandler) AcceptOrgInvite(ctx context.Context, req *pb.AcceptOrgInviteReq) (*pb.AcceptOrgInviteResp, error) {
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	// Joining changes what the PERSON holds — a membership and a role — so
	// only the person may do it: their session, or this domain's own code
	// acting for them (a product accepting through the private surface). An
	// API token is refused before anything is read (org_invite/session-only).
	if err := requirePersonCaller(ctx); err != nil {
		return nil, err
	}
	email, err := h.callerEmail(ctx, userID)
	if err != nil {
		return nil, err
	}
	// READ, then gate, then consume — and the order is the design rather than a
	// preference.
	//
	// The gate now has to know whether this invitation BINDS an address, and it
	// cannot: only the row says. So the row is read first. Consuming first and
	// rolling back on refusal would do it too, but only where a transaction is
	// running, and the one below begins only when DistTx is wired — a refusal on
	// a plain connection would have spent the invitation to say no.
	//
	// Reading leaks nothing the caller did not bring: it answers only for a token
	// they presented, and a wrong token is NOT_FOUND exactly like a spent one.
	tokenHash := sha256Hex(req.GetToken())
	pending, err := h.Query.GetPendingOrgInviteByToken(ctx, &pb.GetPendingOrgInviteByTokenReq{
		TokenHash: tokenHash,
	})
	if status.Code(err) == codes.NotFound {
		return nil, inviteInvalid(ctx)
	}
	if err != nil {
		return nil, err
	}
	invitedEmail := pending.GetEmail()
	bound := invitedEmail != ""
	// A BOUND invitation is for one address and no other. That test used to live
	// in the claim's own WHERE (`AND email = :email`); it moves here because the
	// claim is now keyed on the token, and the same opaque refusal covers it — a
	// guesser must not learn that the token was good but the account was wrong.
	if bound && !h.sameMailbox(invitedEmail, email) {
		return nil, inviteInvalid(ctx)
	}
	if err := inviteVerifiedEmailGate(ctx, h, userID, pending.GetOrgId(), bound); err != nil {
		return nil, err
	}

	// Under the organization's lock (withOrgLock): the grant it writes is
	// checked against the role as it carries now (checkRoleWithinSnapshot), and
	// an edit of that role in the same moment must come before or after it,
	// not between the check and the grant.
	var resp *pb.AcceptOrgInviteResp
	err = h.withOrgLock(ctx, pending.GetOrgId(), func(txCtx context.Context) error {
		var txErr error
		resp, txErr = h.acceptInviteTx(txCtx, userID, true, func(txCtx context.Context) (*pb.ConsumeOrgInviteByTokenResp, error) {
			// Claim by TOKEN, and by the address: an open invitation, or one
			// bound to this account's address. A bind that raced the read above
			// is decided here, in the statement that spends the row.
			return h.Mutation.ConsumeOrgInviteByToken(txCtx, &pb.ConsumeOrgInviteByTokenReq{
				TokenHash: tokenHash,
				UserId:    userID,
				Email:     email,
				EmailKey:  h.emailKeyFor(email),
			})
		})
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// acceptInviteTx spends the invitation claim names and makes the caller a
// member under it. viaLink says whether the caller presented the link: only
// then does accepting a BOUND invitation derive the address.
func (h *AuthServiceHandler) acceptInviteTx(txCtx context.Context, userID string, viaLink bool, claim func(context.Context) (*pb.ConsumeOrgInviteByTokenResp, error)) (*pb.AcceptOrgInviteResp, error) {
	// The not-yet-accepted and not-expired tests sit in the UPDATE's own
	// WHERE, so there is no window between deciding an invitation is good and
	// consuming it — two clicks cannot both win, and any read before is
	// advisory rather than a decision this relies on.
	claimed, err := claim(txCtx)
	// A claim that matches nothing arrives as NotFound, not as an empty
	// response: the mutation carries RETURNING, and the generated write
	// reports zero rows as an error.
	//
	// That is what made the opaque refusal below unreachable. `errInviteInvalid`
	// exists precisely so an unauthenticated guess cannot learn WHICH of the
	// four causes it hit — expired, already accepted, addressed to somebody
	// else, or never existed — and instead of it the caller got a NotFound
	// naming an internal RPC. The anti-probe wording was written, tested by
	// eye, and never sent.
	if status.Code(err) == codes.NotFound {
		return nil, inviteInvalid(txCtx)
	}
	if err != nil {
		return nil, err
	}
	// Kept as well, and deliberately not as belt-and-braces: the two are
	// different shapes of "no row". NotFound is what the generator emits
	// today; an empty org_id is what a caller would see if that ever changed,
	// and proceeding with one would write a membership into no organization.
	// Both answer with the same refusal, which is the property that matters.
	orgID := claimed.GetOrgId()
	if orgID == "" {
		return nil, inviteInvalid(txCtx)
	}
	roleName := claimed.GetRole()

	// The role is resolved from the CLAIMED row, not from anything the
	// request said: the invitation decides the role, the acceptor only
	// decides whether to take it.
	roleID, err := h.roleIDByName(txCtx, orgID, roleName)
	if err != nil {
		return nil, err
	}
	// The role the grant is about to write must be the one the inviter was
	// checked against, and no wider. Refusing rolls the claim back, so the
	// invitation stays unspent for the inviter to replace.
	if err := h.checkRoleWithinSnapshot(txCtx, roleID, claimed.GetRoleSnapshot()); err != nil {
		return nil, err
	}
	// The products' roles it gives must still be the catalogue's and the
	// plan's — checked before the membership is written, so a refusal leaves
	// nothing behind even without a distributed transaction.
	if inviteProductRoles != nil {
		if err := inviteProductRoles.verify(txCtx, h, orgID, claimed); err != nil {
			return nil, err
		}
	}

	// No one joins an organization the operators suspended.
	if err := checkOrgEntry(txCtx, h, orgID); err != nil {
		return nil, err
	}
	addReq := &pb.AddOrgMembershipReq{
		UserId: userID,
		OrgId:  orgID,
		Role:   roleName,
	}
	grantReq := &pb.AssignRoleToUserReq{
		UserId: userID,
		RoleId: roleID,
		OrgId:  orgID,
	}
	// The invitation's kind becomes the membership's (membership_kinds). A
	// person who is already a member — of any kind — is refused by the
	// membership's unique index: a membership has one kind.
	if kindOfClaim != nil {
		kindOfClaim(claimed, addReq)
	}
	if _, err := h.Mutation.AddOrgMembership(txCtx, addReq); err != nil {
		return nil, err
	}
	// org_id on the grant is what scopes it. Empty would mean REALM-WIDE
	// — the role would count in every organization the person belongs to,
	// which is the one outcome an org invitation must never produce.
	if _, err := h.Mutation.AssignRoleToUser(txCtx, grantReq); err != nil {
		return nil, err
	}
	// A BOUND invitation proved the address by being accepted, so record HOW —
	// inside the same transaction as the membership, because a proof recorded
	// against a membership that rolled back is a proof of nothing.
	//
	// Open invitations deliberately do not reach here: the registrant chose the
	// address, so what was proved is that they were authorised, not that the
	// address is theirs.
	//
	// The seam is nil unless `email_verification` is staged — the column does not
	// exist otherwise, and an invitation must not stop working because a project
	// declined that feature.
	//
	// Bound is read from the CLAIMED row: the statement that spent it matched
	// only an open invitation or one bound to this address.
	if viaLink && claimed.GetEmail() != "" {
		if err := markEmailDerived(txCtx, h, userID); err != nil {
			return nil, err
		}
	}
	// Metadata comes from the CLAIMED row — the same statement that spent the
	// invitation — so a caller acting on the pairing knows the acceptance
	// committed. Reading it back with a second query could answer for a row a
	// different request had since consumed.
	resp := &pb.AcceptOrgInviteResp{OrgId: orgID, Role: roleName, Metadata: claimed.GetMetadata()}
	// The products' roles it gives (product_roles), once the person is a
	// member, in this transaction.
	if inviteProductRoles != nil {
		if err := inviteProductRoles.grant(txCtx, h, userID, orgID, claimed, resp); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// inviteRoleCeiling answers whether the caller could give an invitation's
// role in orgID (the same ceiling InviteToOrg applies), once per role name.
// A role the organization no longer has is within anyone's ceiling who may
// give some role: nobody can be given it any more, and withdrawing the
// offer is housekeeping.
func (h *AuthServiceHandler) inviteRoleCeiling(orgID string) func(ctx context.Context, role string) (bool, error) {
	seen := map[string]bool{}
	return func(ctx context.Context, role string) (bool, error) {
		if ok, done := seen[role]; done {
			return ok, nil
		}
		roleID, err := h.roleIDByName(ctx, orgID, role)
		if status.Code(err) == codes.InvalidArgument {
			grantable, gerr := h.grantableRoleIDs(ctx)
			if gerr != nil {
				return false, gerr
			}
			seen[role] = len(grantable) > 0
			return seen[role], nil
		}
		if err != nil {
			return false, err
		}
		_, err = h.checkMayGrantRole(ctx, roleID)
		switch status.Code(err) {
		case codes.OK:
			seen[role] = true
		case codes.PermissionDenied:
			seen[role] = false
		default:
			return false, err
		}
		return seen[role], nil
	}
}

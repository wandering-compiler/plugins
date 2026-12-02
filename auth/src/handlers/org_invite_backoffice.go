package handlers

import (
	"context"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// The sentences a person reads for an invitation of an existing account.
// Mirrored into plugin.yaml by `make plugin-msgids-sync` (see errors.go).
//
//w17:msgid
const (
	MsgInviteEmailOrAccount  = "Invite either an email address or an existing account, not both."
	MsgInviteAccountUnknown  = "There is no such account."
	MsgInviteAccountDisabled = "This account is disabled or erased, so it cannot be invited."
	MsgInviteAccountMachine  = "A machine account joins its organization when it is created, not by an invitation."
)

// The codes a client branches on for them.
const (
	// CodeInviteEmailOrAccount: both email and user_id named, or user_id on
	// the member's InviteToOrg.
	CodeInviteEmailOrAccount  = "INVITE_EMAIL_OR_ACCOUNT"
	CodeInviteAccountUnknown  = "INVITE_ACCOUNT_UNKNOWN"
	CodeInviteAccountDisabled = "INVITE_ACCOUNT_DISABLED"
	CodeInviteAccountMachine  = "INVITE_ACCOUNT_MACHINE"
)

func init() {
	refuseAccountInvite = func(ctx context.Context, req *pb.InviteToOrgReq) error {
		if req.GetUserId() == "" {
			return nil
		}
		return refusal(ctx, codes.InvalidArgument, "InviteToOrg: an existing account is invited by the backoffice (InviteToOrgAdmin) — name its address",
			CodeInviteEmailOrAccount, "user_id", MsgInviteEmailOrAccount, nil)
	}
}

// InviteToOrgAdmin is the backoffice's invitation: into the organization the
// request names by its slug (`org`), which its operator is usually no member
// of. Realm-wide and gated by the endpoint ACL, as the backoffice's
// product-role and plan methods are — a method of its own, not a mode of
// InviteToOrg, because InviteToOrg is every member's and a project's default
// role commonly grants it to every account: a realm path through it would let
// anyone invite themselves into any organization. The role ceiling applies
// against what the caller holds where it acts.
func (h *AuthServiceHandler) InviteToOrgAdmin(ctx context.Context, req *pb.InviteToOrgReq) (*pb.InviteToOrgResp, error) {
	if resp, done, err := underOrgLock(ctx, h, h.backofficeInviteLockOrg(ctx, req.GetOrg()), req, h.InviteToOrgAdmin); done {
		return resp, err
	}
	inviter, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	if err := h.refuseBackofficeInvitesInsideOrg(ctx, "InviteToOrgAdmin"); err != nil {
		return nil, err
	}
	orgID, err := h.backofficeOrgBySlug(ctx, "InviteToOrgAdmin", req.GetOrg())
	if err != nil {
		return nil, err
	}
	bound := req.GetUserId() != ""
	if bound {
		if req, err = h.inviteAccountAddress(ctx, req); err != nil {
			return nil, err
		}
	}
	resp, err := h.inviteInto(ctx, orgID, inviter, req)
	if err != nil {
		return nil, err
	}
	// The person accepts it from their own list: the link would only be one
	// more credential in the operator's hands.
	if bound && h.HideAccountInviteLink && inviteAcceptFromListStaged {
		resp.Token = ""
	}
	return resp, nil
}

// inviteAccountAddress is req bound to the existing account it names
// (user_id): the account's current address in place of `email`, which the
// request must leave empty. A disabled or erased account cannot accept and a
// machine account joins its organization only when it is created — each is
// refused before anything is written.
func (h *AuthServiceHandler) inviteAccountAddress(ctx context.Context, req *pb.InviteToOrgReq) (*pb.InviteToOrgReq, error) {
	if req.GetEmail() != "" {
		return nil, refusal(ctx, codes.InvalidArgument, "InviteToOrgAdmin: name email or user_id, not both",
			CodeInviteEmailOrAccount, "user_id", MsgInviteEmailOrAccount, nil)
	}
	got, err := h.Query.GetUserById(ctx, &pb.GetUserByIdReq{UserId: req.GetUserId()})
	if status.Code(err) == codes.NotFound {
		return nil, refusal(ctx, codes.NotFound, "InviteToOrgAdmin: no account "+req.GetUserId(),
			CodeInviteAccountUnknown, "user_id", MsgInviteAccountUnknown, nil)
	}
	if err != nil {
		return nil, err
	}
	user := got.GetUser()
	// An erased account is disabled for good, so one gate answers both.
	if signInDisabledGate(user) != nil {
		return nil, refusal(ctx, codes.FailedPrecondition, "InviteToOrgAdmin: the account is disabled or erased",
			CodeInviteAccountDisabled, "user_id", MsgInviteAccountDisabled, nil)
	}
	if isBotAccount(user) {
		return nil, refusal(ctx, codes.FailedPrecondition, "InviteToOrgAdmin: a machine account is not invited",
			CodeInviteAccountMachine, "user_id", MsgInviteAccountMachine, nil)
	}
	bound, ok := proto.Clone(req).(*pb.InviteToOrgReq)
	if !ok {
		return nil, status.Error(codes.Internal, "InviteToOrgAdmin: the request could not be copied")
	}
	bound.Email = user.GetEmail()
	return bound, nil
}

// RevokeOrgInvites is the backoffice withdrawing the invitations it picked
// from the realm-wide OrgInvites list, in whatever organizations they are —
// realm-wide and gated by the endpoint ACL, as InviteToOrgAdmin. Every one is held to the role ceiling first, as RevokeOrgInvite
// holds a member — one above the caller refuses the whole call before any is
// closed. An id no longer pending (accepted, closed, unknown) is skipped.
func (h *AuthServiceHandler) RevokeOrgInvites(ctx context.Context, req *pb.RevokeOrgInvitesReq) (*pb.RevokeOrgInvitesResp, error) {
	callerID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	if err := h.refuseBackofficeInvitesInsideOrg(ctx, "RevokeOrgInvites"); err != nil {
		return nil, err
	}
	var pending []*pb.PendingOrgInviteRef
	for _, id := range req.GetIds() {
		ref, err := h.Query.GetPendingOrgInvite(ctx, &pb.GetPendingOrgInviteReq{Id: id})
		if status.Code(err) == codes.NotFound {
			continue
		}
		if err != nil {
			return nil, err
		}
		if ok, err := h.inviteRoleCeiling(ref.GetOrgId())(ctx, ref.GetRole()); err != nil {
			return nil, err
		} else if !ok {
			return nil, refusal(ctx, codes.PermissionDenied, "revoke org invites: invitation "+id+" offers a role above the caller's",
				CodeInviteAboveCaller, "ids", MsgInviteAboveCaller, nil)
		}
		pending = append(pending, ref)
	}
	revoked := int32(0)
	for _, ref := range pending {
		// Closed in its own organization (org_id in the statement's WHERE),
		// not deleted: the row stays, with who withdrew it.
		_, err := h.Mutation.CloseOrgInvite(ctx, &pb.CloseOrgInviteReq{
			InviteId: ref.GetId(),
			OrgId:    ref.GetOrgId(),
			ClosedBy: callerID,
		})
		if status.Code(err) == codes.NotFound {
			continue // accepted or closed since it was read
		}
		if err != nil {
			return nil, err
		}
		revoked++
	}
	return &pb.RevokeOrgInvitesResp{Revoked: revoked}, nil
}

// refuseBackofficeInvitesInsideOrg is the backoffice invitation methods'
// gate, the one their product-role and plan siblings have: from inside an
// organization only for a caller holding the method realm-wide, and only for
// a method the lock gates (an endpoint the ACL guards) — unbound, nothing
// says who may call it, so nobody does.
func (h *AuthServiceHandler) refuseBackofficeInvitesInsideOrg(ctx context.Context, method string) error {
	if orgID := scopeOrg(ctx); orgID != "" && !h.heldRealmWide(ctx, method) {
		return status.Error(codes.PermissionDenied,
			"backoffice_invites: "+method+" is the backoffice's and acts realm-wide, not from inside an organization — invite into your own with InviteToOrg")
	}
	if !lockGatesCall(ctx, h.Lock, pb.AuthService_ServiceDesc.ServiceName, method) {
		return status.Error(codes.PermissionDenied, "backoffice_invites: the backoffice's invitation methods need the endpoint ACL — "+method+" is not in the lock")
	}
	return nil
}

// backofficeOrgBySlug is the live organization named by slug.
func (h *AuthServiceHandler) backofficeOrgBySlug(ctx context.Context, method, slug string) (string, error) {
	if slug == "" {
		return "", refusal(ctx, codes.InvalidArgument, method+": name the organization (org, its slug)", CodeOrganizationRequired, "org", MsgBackofficeNameOrg, nil)
	}
	o, err := h.Query.GetOrganizationBySlug(ctx, &pb.GetOrganizationBySlugReq{Slug: slug})
	if status.Code(err) == codes.NotFound {
		return "", refusal(ctx, codes.NotFound, fmt.Sprintf("%s: no organization %q", method, slug), CodeOrganizationUnknown, "org", MsgOrganizationUnknown, map[string]string{"org": slug})
	}
	if err != nil {
		return "", err
	}
	return o.GetId(), nil
}

// backofficeInviteLockOrg is the organization InviteToOrgAdmin locks: the one
// it already holds, else the one the request names; "" when it cannot be read
// — the method's own run then refuses.
func (h *AuthServiceHandler) backofficeInviteLockOrg(ctx context.Context, slug string) string {
	if held, _ := ctx.Value(orgLockKey{}).(string); held != "" {
		return held
	}
	id, err := h.backofficeOrgBySlug(ctx, "InviteToOrgAdmin", slug)
	if err != nil {
		return ""
	}
	return id
}

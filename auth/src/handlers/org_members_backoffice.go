package handlers

import (
	"context"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file implements the `backoffice_members` feature: the backoffice makes
// an existing account a member of any organization directly — no invitation,
// no link — the way the backoffice invites into one (InviteToOrgAdmin).
// Realm-wide and only under the endpoint ACL, for the reason the backoffice's
// invitations are: a project's default role commonly grants AuthService.* to
// every account, and a member path through this would let anyone join any
// organization. The role is held to the operator's ceiling under the
// organization's lock.

// The sentences a person reads for its refusals. Mirrored into plugin.yaml by
// `make plugin-msgids-sync` (see errors.go).
//
//w17:msgid
const (
	MsgMemberAccountUnknown  = "There is no such account."
	MsgMemberAccountDisabled = "This account is disabled or erased, so it cannot become a member."
	MsgMemberAccountMachine  = "A machine account joins its organization when it is created."
	MsgAlreadyMember         = "This person is already a member of the organization."
)

// The codes a client branches on for them.
const (
	CodeMemberAccountUnknown  = "MEMBER_ACCOUNT_UNKNOWN"
	CodeMemberAccountDisabled = "MEMBER_ACCOUNT_DISABLED"
	CodeMemberAccountMachine  = "MEMBER_ACCOUNT_MACHINE"
	CodeAlreadyMember         = "ALREADY_MEMBER"
)

// AddOrgMemberAdmin makes the account a member of the organization the
// request names by its slug, with the role granted THERE — membership first
// and org_id on the grant, as accepting an invitation writes them. The whole
// call runs under that organization's lock. Like the backoffice's other
// writes it is not bound by the operator's role ceiling.
func (h *AuthServiceHandler) AddOrgMemberAdmin(ctx context.Context, req *pb.AddOrgMemberAdminReq) (*pb.AddOrgMemberAdminResp, error) {
	if resp, done, err := underOrgLock(ctx, h, h.backofficeMemberLockOrg(ctx, req.GetOrg()), req, h.AddOrgMemberAdmin); done {
		return resp, err
	}
	if _, err := callerUserID(ctx); err != nil {
		return nil, Unauthenticated(err)
	}
	if err := h.refuseBackofficeMembersInsideOrg(ctx, "AddOrgMemberAdmin"); err != nil {
		return nil, err
	}
	orgID, err := h.backofficeMemberOrg(ctx, req.GetOrg())
	if err != nil {
		return nil, err
	}
	userID := req.GetUserId()
	if err := h.refuseUnjoinableAccount(ctx, userID); err != nil {
		return nil, err
	}
	// The organization's catalogue, as an invitation's role: a session-realm
	// role held in an organization.
	roleID, err := h.roleIDByName(ctx, orgID, req.GetRole())
	if err != nil {
		return nil, err
	}
	// No role ceiling: the backoffice is not bound by what its operator holds
	// in the organization (see backofficeCallKey).
	member, err := h.Query.GetOrgMember(ctx, &pb.GetOrgMemberReq{UserId: userID, OrgId: orgID})
	if err != nil && status.Code(err) != codes.NotFound {
		return nil, err
	}
	if member.GetUserId() != "" {
		return nil, h.alreadyMember(ctx, orgID)
	}
	// Both writes in the lock's transaction (underOrgLock above): a grant
	// without its membership, or the reverse, never commits.
	added, err := h.Mutation.AddOrgMembership(ctx, &pb.AddOrgMembershipReq{
		UserId: userID, OrgId: orgID, Role: req.GetRole(),
	})
	if isUniqueConflict(err) {
		// A membership that started after the read above.
		return nil, h.alreadyMember(ctx, orgID)
	}
	if err != nil {
		return nil, err
	}
	if _, err := h.Mutation.AssignRoleToUser(ctx, &pb.AssignRoleToUserReq{
		UserId: userID, RoleId: roleID, OrgId: orgID,
	}); err != nil {
		return nil, err
	}
	return &pb.AddOrgMemberAdminResp{MembershipId: added.GetMembership().GetId()}, nil
}

func (h *AuthServiceHandler) alreadyMember(ctx context.Context, orgID string) error {
	return refusal(ctx, codes.AlreadyExists, "AddOrgMemberAdmin: the account is a live member of organization "+orgID,
		CodeAlreadyMember, "user_id", MsgAlreadyMember, nil)
}

// refuseUnjoinableAccount refuses an account that is unknown, disabled or
// erased (it cannot sign in to act as the member), or a machine account (one
// joins its organization when it is created, with an API-realm role).
func (h *AuthServiceHandler) refuseUnjoinableAccount(ctx context.Context, userID string) error {
	got, err := h.Query.GetUserById(ctx, &pb.GetUserByIdReq{UserId: userID})
	if status.Code(err) == codes.NotFound {
		return refusal(ctx, codes.NotFound, "AddOrgMemberAdmin: no account "+userID,
			CodeMemberAccountUnknown, "user_id", MsgMemberAccountUnknown, nil)
	}
	if err != nil {
		return err
	}
	user := got.GetUser()
	// An erased account is disabled for good, so one gate answers both.
	if signInDisabledGate(user) != nil {
		return refusal(ctx, codes.FailedPrecondition, "AddOrgMemberAdmin: the account is disabled or erased",
			CodeMemberAccountDisabled, "user_id", MsgMemberAccountDisabled, nil)
	}
	if isBotAccount(user) {
		return refusal(ctx, codes.FailedPrecondition, "AddOrgMemberAdmin: a machine account is not added to an organization",
			CodeMemberAccountMachine, "user_id", MsgMemberAccountMachine, nil)
	}
	return nil
}

// refuseBackofficeMembersInsideOrg is the backoffice invitations' gate: from
// inside an organization only for a caller holding the method realm-wide, and
// only for a method the lock gates — unbound, nothing says who may call it,
// so nobody does.
func (h *AuthServiceHandler) refuseBackofficeMembersInsideOrg(ctx context.Context, method string) error {
	if orgID := scopeOrg(ctx); orgID != "" && !h.heldRealmWide(ctx, method) {
		return status.Error(codes.PermissionDenied,
			"backoffice_members: "+method+" is the backoffice's and acts realm-wide, not from inside an organization")
	}
	if !lockGatesCall(ctx, h.Lock, pb.AuthService_ServiceDesc.ServiceName, method) {
		return status.Error(codes.PermissionDenied, "backoffice_members: "+method+" needs the endpoint ACL — it is not in the lock")
	}
	return nil
}

// backofficeMemberOrg is the live organization named by slug.
func (h *AuthServiceHandler) backofficeMemberOrg(ctx context.Context, slug string) (string, error) {
	if slug == "" {
		return "", refusal(ctx, codes.InvalidArgument, "AddOrgMemberAdmin: name the organization (org, its slug)", CodeOrganizationRequired, "org", MsgBackofficeNameOrg, nil)
	}
	o, err := h.Query.GetOrganizationBySlug(ctx, &pb.GetOrganizationBySlugReq{Slug: slug})
	if status.Code(err) == codes.NotFound {
		return "", refusal(ctx, codes.NotFound, fmt.Sprintf("AddOrgMemberAdmin: no organization %q", slug), CodeOrganizationUnknown, "org", MsgOrganizationUnknown, map[string]string{"org": slug})
	}
	if err != nil {
		return "", err
	}
	return o.GetId(), nil
}

// backofficeMemberLockOrg is the organization AddOrgMemberAdmin locks: the
// one it already holds, else the one the request names; "" when it cannot be
// read — the method's own run then refuses.
func (h *AuthServiceHandler) backofficeMemberLockOrg(ctx context.Context, slug string) string {
	if held, _ := ctx.Value(orgLockKey{}).(string); held != "" {
		return held
	}
	id, err := h.backofficeMemberOrg(ctx, slug)
	if err != nil {
		return ""
	}
	return id
}

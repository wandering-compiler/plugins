package handlers

import (
	"context"

	"google.golang.org/grpc/codes"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file exists only when BOTH `service_account` and `org_membership` are on
// (plugin.yaml, `go_files_combined`): it is what organizations add to machine
// accounts. service_account.go alone serves a realm WITHOUT organizations — one
// organization, the owner of the software — and cannot name the membership
// calls, which do not exist there.
func init() {
	botOrgs = &botOrgScope{
		active:   activeOrgID,
		enroll:   enrollBotInOrg,
		accounts: orgMemberAccounts,
		isMember: isOrgMember,
		isMemberOf: func(ctx context.Context, h *AuthServiceHandler, userID, orgID string) (bool, error) {
			resp, err := h.Query.GetOrgMember(ctx, &pb.GetOrgMemberReq{UserId: userID, OrgId: orgID})
			if notFoundOK(err) != nil {
				return false, err
			}
			return resp.GetUserId() != "", nil
		},
		lock: lockBotOrg,
	}
}

// lockBotOrg takes orgID's row lock in the machine account's transaction
// (lockOrgRow) and marks txCtx as under it, as withOrgLock does: a ceiling
// re-checked there then reads the caller's grants now (heldUnderOrgLock), and a
// change composed into the transaction takes no second lock.
func lockBotOrg(h *AuthServiceHandler, txCtx context.Context, orgID string) (context.Context, error) {
	if err := h.lockOrgRow(txCtx, orgID); err != nil {
		return nil, err
	}
	return context.WithValue(txCtx, orgLockKey{}, orgID), nil
}

// enrollBotInOrg makes the new machine account a member of the organization and
// grants its role there.
//
// MEMBERSHIP FIRST, and it is not decoration.
//
// An org-scoped role granted with no organization lands as `org_id NULL`, which
// the org axis counts only for roles declared realm-wide — so the grant applies
// NOWHERE and the bot authenticates with an empty permission set. And without a
// membership there is no organization for the console to infer, so an
// unattended caller with no `W17-Org` header has no scope either: a token
// minted through the UI pushes nothing and reports "no permissions resolved
// for this principal".
func enrollBotInOrg(txCtx context.Context, h *AuthServiceHandler, userID, roleID, orgID string, writeKind membershipWrite) error {
	add := &pb.AddOrgMembershipReq{UserId: userID, OrgId: orgID, Role: "member"}
	if writeKind != nil {
		writeKind(add)
	}
	if _, err := h.Mutation.AddOrgMembership(txCtx, add); err != nil {
		return err
	}
	// Granted INSIDE that organization, for the same reason.
	_, err := h.Mutation.AssignRoleToUser(txCtx, &pb.AssignRoleToUserReq{
		UserId: userID, RoleId: roleID, OrgId: orgID,
	})
	return err
}

// orgMemberAccounts lists the members of the caller's organization; ListBots
// keeps the machine accounts among them.
func orgMemberAccounts(ctx context.Context, h *AuthServiceHandler) ([]*pb.User, error) {
	orgID, err := activeOrgID(ctx)
	if err != nil {
		return nil, refuseAs(ctx, codes.FailedPrecondition, errSelectOrgForBots, CodeOrganizationRequired, "", MsgSelectOrgForBots, nil)
	}
	resp, err := h.Query.ListOrgMemberAccounts(ctx, &pb.ListOrgMemberAccountsReq{OrgId: orgID})
	if err != nil {
		return nil, err
	}
	return resp.GetAccounts(), nil
}

// isOrgMember reports whether userID belongs to the caller's organization.
func isOrgMember(ctx context.Context, h *AuthServiceHandler, userID string) (bool, error) {
	orgID, err := activeOrgID(ctx)
	if err != nil {
		return false, refuseAs(ctx, codes.FailedPrecondition, errSelectOrgForToken, CodeOrganizationRequired, "", MsgSelectOrgForToken, nil)
	}
	resp, err := h.Query.GetOrgMember(ctx, &pb.GetOrgMemberReq{UserId: userID, OrgId: orgID})
	// The query answers "no such member" with NotFound. Passed up, its text
	// would tell another organization's account from the caller's own.
	if notFoundOK(err) != nil {
		return false, err
	}
	return resp.GetUserId() != "", nil
}

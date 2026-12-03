package handlers

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file implements the `admin_realm_roles` feature: the admin gives and
// takes a realm-wide role of an existing account, from the Users page. It
// stands beside admin_accounts' CreateAccount and shares its gate — the
// endpoint ACL, a signed-in person, realm-wide only — and its ceiling: an
// operator gives or takes only a role every permission of which they hold.
//
// Only a session-realm role that is held realm-wide. A role held in an
// organization given realm-wide would count in every organization; an
// API-realm role is a machine account's, and a person's session never counts
// it. Taking a wildcard role is held to the rule Disable keeps: the realm is
// never left without an active account able to administer it.

// The sentences a person reads for its refusals. Mirrored into plugin.yaml by
// `make plugin-msgids-sync` (see errors.go).
//
//w17:msgid
const (
	MsgRealmRoleUnknown   = "There is no role {role}."
	MsgRealmRoleOrgHeld   = "This role is held in an organization. Give it through the organization's membership."
	MsgRealmRoleMachine   = "This role is for machine accounts. A person's account cannot use it."
	MsgRealmRoleAccount   = "This account is erased or a machine account, so its roles are not changed here."
	MsgRealmRoleNoAccount = "There is no such account."
)

// The codes a client branches on for them.
const (
	CodeRealmRoleUnknown   = "REALM_ROLE_UNKNOWN"
	CodeRealmRoleOrgHeld   = "REALM_ROLE_ORG_HELD"
	CodeRealmRoleMachine   = "REALM_ROLE_FOR_MACHINES"
	CodeRealmRoleAccount   = "REALM_ROLE_ACCOUNT"
	CodeRealmRoleNoAccount = "REALM_ROLE_NO_ACCOUNT"
)

// AssignRealmRole grants the role realm-wide to each picked account
// (UserRoleAssigned). An account already holding it realm-wide is left as it
// is.
func (h *AuthServiceHandler) AssignRealmRole(ctx context.Context, req *pb.RealmRoleReq) (*pb.RealmRoleResp, error) {
	role, err := h.realmRoleCall(ctx, "AssignRealmRole", req)
	if err != nil {
		return nil, err
	}
	// Every account first, so a refused one leaves nothing granted.
	for _, id := range req.GetIds() {
		if err := h.refuseRealmRoleAccount(ctx, id); err != nil {
			return nil, err
		}
	}
	changed := int32(0)
	err = h.inTx(ctx, func(txCtx context.Context) error {
		for _, id := range req.GetIds() {
			_, err := h.Mutation.AssignRoleToUser(txCtx, &pb.AssignRoleToUserReq{UserId: id, RoleId: role.GetId()})
			if isUniqueConflict(err) {
				continue // holds it realm-wide already
			}
			if err != nil {
				return err
			}
			changed++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &pb.RealmRoleResp{Changed: changed}, nil
}

// RevokeRealmRole ends the role's realm-wide grant of each picked account, the
// operator recorded (UserRoleRevoked). An account not holding it is skipped.
// Taking a wildcard role is refused when it would leave no active account
// able to administer the realm — checked and written in one transaction that
// first locks those accounts, as DisableAccounts does.
func (h *AuthServiceHandler) RevokeRealmRole(ctx context.Context, req *pb.RealmRoleReq) (*pb.RealmRoleResp, error) {
	role, err := h.realmRoleCall(ctx, "RevokeRealmRole", req)
	if err != nil {
		return nil, err
	}
	operator, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	changed := int32(0)
	err = h.inTx(ctx, func(txCtx context.Context) error {
		if role.GetAllPermissions() {
			if err := h.refuseTakingTheLastWildcard(txCtx, role.GetId(), req.GetIds()); err != nil {
				return err
			}
		}
		for _, id := range req.GetIds() {
			_, err := h.Mutation.RevokeRoleFromUser(txCtx, &pb.RevokeRoleFromUserReq{UserId: id, RoleId: role.GetId(), RevokedBy: operator})
			if status.Code(err) == codes.NotFound {
				continue // holds no live realm-wide grant of it
			}
			if err != nil {
				return err
			}
			changed++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &pb.RealmRoleResp{Changed: changed}, nil
}

// realmRoleCall is what both methods check before anything is written: the
// gate, the selection, the role — a session-realm role held realm-wide — and
// the operator's ceiling over it.
func (h *AuthServiceHandler) realmRoleCall(ctx context.Context, method string, req *pb.RealmRoleReq) (*pb.Role, error) {
	if _, err := callerUserID(ctx); err != nil {
		return nil, Unauthenticated(err)
	}
	// A signed-in person, as for CreateAccount: an API token does not change
	// who holds what.
	if err := requireSessionCaller(ctx); err != nil {
		return nil, err
	}
	if err := h.realmAdminGate(ctx, "admin_realm_roles", method); err != nil {
		return nil, err
	}
	if len(req.GetIds()) == 0 {
		return nil, emptySelection(ctx)
	}
	name := req.GetRole()
	got, err := h.Query.GetRoleByName(ctx, &pb.GetRoleByNameReq{Name: name})
	if status.Code(err) == codes.NotFound || (err == nil && got.GetId() == "") {
		return nil, refusal(ctx, codes.InvalidArgument, method+": no role "+name,
			CodeRealmRoleUnknown, "role", MsgRealmRoleUnknown, map[string]string{"role": name})
	}
	if err != nil {
		return nil, err
	}
	if isAPIRealmRow(got) {
		return nil, refusal(ctx, codes.InvalidArgument, method+": role "+name+" belongs to the API realm (a machine account's)",
			CodeRealmRoleMachine, "role", MsgRealmRoleMachine, nil)
	}
	if isOrgHeldRoleRow(got) {
		return nil, refusal(ctx, codes.InvalidArgument, method+": role "+name+" is held in an organization, not realm-wide",
			CodeRealmRoleOrgHeld, "role", MsgRealmRoleOrgHeld, nil)
	}
	// Giving and taking alike: taking a role is the ceiling's business too,
	// or an operator could strip an administrator above them.
	if _, err := h.checkMayGrantRole(ctx, got.GetId()); err != nil {
		return nil, err
	}
	return got, nil
}

// refuseRealmRoleAccount refuses an account that is unknown, erased (a role
// would give a record nobody can use something to hold) or a machine account
// (its roles are API-realm ones, given where it is created).
func (h *AuthServiceHandler) refuseRealmRoleAccount(ctx context.Context, userID string) error {
	got, err := h.Query.GetUserById(ctx, &pb.GetUserByIdReq{UserId: userID})
	if status.Code(err) == codes.NotFound {
		return refusal(ctx, codes.NotFound, "no account "+userID,
			CodeRealmRoleNoAccount, "ids", MsgRealmRoleNoAccount, nil)
	}
	if err != nil {
		return err
	}
	if user := got.GetUser(); user.GetErasedAt() != nil || isBotAccount(user) {
		return refusal(ctx, codes.FailedPrecondition, "account "+userID+" is erased or a machine account",
			CodeRealmRoleAccount, "ids", MsgRealmRoleAccount, nil)
	}
	return nil
}

// refuseTakingTheLastWildcard refuses ending roleID's grants of the accounts
// in ids when no active account would be left holding a wildcard role: the
// realm's administrators (AuthQuery.ListRealmSuperadmins, less a disabled or
// erased account and an API-realm grant) are read, locked (LockUsers, in id
// order) and read again, as listRealmAdmins does, so two operators taking the
// role from each other at once cannot both pass. A realm with none already
// refuses nothing, as LAST_ADMIN does not.
func (h *AuthServiceHandler) refuseTakingTheLastWildcard(txCtx context.Context, roleID string, ids []string) error {
	first, err := h.activeWildcardGrants(txCtx)
	if err != nil || len(first) == 0 {
		return err
	}
	var holders []string
	seen := map[string]bool{}
	for _, g := range first {
		if !seen[g.GetUserId()] {
			seen[g.GetUserId()] = true
			holders = append(holders, g.GetUserId())
		}
	}
	if _, err := h.Query.LockUsers(txCtx, &pb.LockUsersReq{Ids: holders}); err != nil {
		return err
	}
	grants, err := h.activeWildcardGrants(txCtx)
	if err != nil || len(grants) == 0 {
		return err
	}
	taking := make(map[string]bool, len(ids))
	for _, id := range ids {
		taking[id] = true
	}
	for _, g := range grants {
		if !taking[g.GetUserId()] || g.GetRoleId() != roleID {
			return nil // someone keeps a wildcard
		}
	}
	return refusal(txCtx, codes.FailedPrecondition,
		"taking the role leaves no active account able to administer the realm",
		CodeLastAdmin, "ids", MsgLastAdmin, nil)
}

// activeWildcardGrants is every live wildcard grant of an active account in
// the session realm.
func (h *AuthServiceHandler) activeWildcardGrants(ctx context.Context) ([]*pb.RealmSuperadminRow, error) {
	resp, err := h.Query.ListRealmSuperadmins(ctx, &pb.ListRealmSuperadminsReq{})
	if err != nil {
		return nil, err
	}
	var out []*pb.RealmSuperadminRow
	for _, g := range resp.GetGrants() {
		if g.GetDisabledAt() == nil && g.GetErasedAt() == nil && !isAPIRealmRow(g) {
			out = append(out, g)
		}
	}
	return out, nil
}

// isOrgHeldRoleRow reports whether a role row is held in an organization:
// org_scoped (`(w17.acl_roles).scope: ORG`) or an organization's own
// (org_roles). By reflection, because both fields exist only with their
// features: without them no role is held in an organization.
func isOrgHeldRoleRow(r *pb.Role) bool {
	m := r.ProtoReflect()
	fields := m.Descriptor().Fields()
	if fd := fields.ByName(protoreflect.Name("org_scoped")); fd != nil && m.Get(fd).Bool() {
		return true
	}
	if fd := fields.ByName(protoreflect.Name("org_id")); fd != nil && m.Get(fd).String() != "" {
		return true
	}
	return false
}

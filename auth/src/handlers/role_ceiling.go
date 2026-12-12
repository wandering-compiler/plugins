package handlers

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
	"github.com/wandering-compiler/sdk/go/lib/acllock"
	"github.com/wandering-compiler/sdk/go/lib/principal"
)

// A role may be handed out only by someone who holds EVERY permission it
// carries — the role ceiling.
//
// Without it, whoever may invite at all could mint an org-admin, and the
// invitee could then mint the next one: an endpoint ACL decides WHETHER a
// caller may grant, and nothing decided WHAT. Holding the role yourself is the
// common case and is covered by the same test — your own role's permissions
// are a subset of your own permissions by construction. A role you do not hold
// passes too, as long as you hold everything in it, which is what lets an
// administrator hand out narrower roles than their own.
//
// "What the caller holds" is the permission set Authenticate resolved for THIS
// request — after the realm, the active organization and an API token's
// subset have all had their say — read off the envelope the gateway threads
// in. Recomputing it here would be a second resolver that has to agree with
// the first one, and the day it did not, the ceiling would sit somewhere the
// access checks do not.
//
// Checked at the moment of granting. An invitation's grant is written LATER,
// at accept, so the invitation also stores what the role carried when it was
// checked, and accept refuses a role that has since grown past it. A role of
// all_permissions is stored as that (`<role>:*`), not as the lock it expanded
// to: the lock grows with every method the project adds, and a role that
// still grants everything has not changed. A ceiling
// that later drops does not revoke what was granted under it — that is
// membership management, not this.
//
// Staged with `org_membership` and with `service_account`, each of which
// brings both things it reads: the AuthResp envelope (authenticate_turnkey) and
// the role catalogue (rbac). Its callers — a membership's role change
// (org_membership_role.go), org_invite (which requires org_membership) and
// service_account — have one or the other; it reads no organization.

// errRoleAboveCaller is the refusal. It names the rule, not the missing
// permissions: the list would describe the role's contents to someone who has
// just been told they may not hand it out.
var errRoleAboveCaller = errors.New("that role carries permissions you do not hold — a role can be granted only by someone who holds everything it grants")

// errCallerPermissionsUnknown is the refusal when the request carries no
// resolved permission set — a direct gRPC call past the gateway. Fails closed:
// "could not tell" must not read as "nothing to exceed".
var errCallerPermissionsUnknown = errors.New("the request carries no resolved permissions, so a role ceiling cannot be checked")

// errRoleMovedSinceInvite is the refusal at accept when the role is no longer
// the one the inviter was checked against. The invitation stays unspent (the
// accept rolls back), so the inviter can revoke it and send a new one.
var errRoleMovedSinceInvite = errors.New("this invitation's role has changed since it was sent — ask for a new invitation")

// grantableRoleIDs returns the ids of every role the caller may grant.
//
// One function for both questions — "which roles may I be offered" and "may I
// grant this one" — so a picker and the endpoint behind it cannot disagree.
func (h *AuthServiceHandler) grantableRoleIDs(ctx context.Context) (map[string]bool, error) {
	held, err := h.callerHeldNow(ctx)
	if err != nil {
		return nil, err
	}
	catalogue, err := h.roleCatalogue(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for id, carried := range catalogue {
		if carried != nil && allHeld(carried, held) {
			out[id] = true
		}
	}
	return out, nil
}

// heldNow, set by org_membership, narrows the caller's resolved permissions to
// what their grants still carry, read inside an organization's lock
// (withOrgLock); it leaves them as they are elsewhere. nil without
// organizations.
var heldNow func(ctx context.Context, h *AuthServiceHandler, held map[int32]bool) (map[int32]bool, error)

// callerHeldNow is what every ceiling compares against: the permissions
// Authenticate resolved for this request (callerHeldPermissions), less any
// whose every grant the caller has lost since — read under the organization's
// lock, when the check runs under one (heldNow). A caller demoted while their
// request waited for the lock is judged by what they hold after the demotion.
func (h *AuthServiceHandler) callerHeldNow(ctx context.Context) (map[int32]bool, error) {
	held, err := callerHeldPermissions(ctx)
	if err != nil || heldNow == nil {
		return held, err
	}
	return heldNow(ctx, h, held)
}

// callerHeldPermissions is the permission set Authenticate resolved for this
// request, off the envelope.
func callerHeldPermissions(ctx context.Context) (map[int32]bool, error) {
	var who pb.AuthResp
	if err := principal.Envelope(ctx, &who); err != nil {
		return nil, status.Error(codes.PermissionDenied, errCallerPermissionsUnknown.Error())
	}
	held := make(map[int32]bool, len(who.GetPermissionIds()))
	for _, id := range who.GetPermissionIds() {
		held[id] = true
	}
	return held, nil
}

// roleCatalogue maps every role id to the permissions it carries, a wildcard
// expanded from the deployed lock the way Authenticate expands it.
//
// A wildcard with no lock to expand from maps to nil — unknowable, and every
// caller refuses it. An empty expansion would otherwise be a subset of
// anything, and the most powerful role would be the one anyone could hand out.
func (h *AuthServiceHandler) roleCatalogue(ctx context.Context) (map[string][]int32, error) {
	grants, err := h.roleGrants(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]int32, len(grants))
	for id, g := range grants {
		out[id] = expandRoleGrant(g, h.Lock)
	}
	return out, nil
}

// roleGrants maps every role id to its grant as declared, the wildcard
// unexpanded.
func (h *AuthServiceHandler) roleGrants(ctx context.Context) (map[string]*pb.RoleGrant, error) {
	resp, err := h.Query.ListRoleGrants(ctx, &pb.ListRoleGrantsReq{})
	if err != nil {
		return nil, err
	}
	out := make(map[string]*pb.RoleGrant, len(resp.GetGrants()))
	for _, g := range resp.GetGrants() {
		out[g.GetRoleId()] = g
	}
	return out, nil
}

// expandRoleGrant returns what a role carries — never nil for a role whose
// contents are known, nil for a wildcard that cannot be expanded.
//
// A wildcard over a lock that EXISTS but allocates nothing — a domain with no
// endpoint catalogue — is known: "everything" here is nothing, the empty list.
// GrantAll answers nil for both an absent lock and an empty one, and read as
// "cannot be expanded" that refused every acceptance of an invitation to an
// all_permissions role in such a domain, and wrote snapshots that never
// matched. nil stays for the case it
// means: no lock at all.
func expandRoleGrant(g *pb.RoleGrant, lock *acllock.Lock) []int32 {
	if g.GetAllPermissions() {
		if lock == nil {
			return nil
		}
		if ids := acllock.GrantAll(lock); ids != nil {
			return ids
		}
		return []int32{}
	}
	if g.GetPermissionIds() == nil {
		return []int32{}
	}
	return g.GetPermissionIds()
}

func allHeld(carried []int32, held map[int32]bool) bool {
	for _, id := range carried {
		if !held[id] {
			return false
		}
	}
	return true
}

// checkMayGrantRole refuses a role above the caller's ceiling, and otherwise
// returns the role's snapshot — what it carried at the moment it was checked —
// for a grant that is written later (an invitation, an open registration
// policy) to be held to.
func (h *AuthServiceHandler) checkMayGrantRole(ctx context.Context, roleID string) (string, error) {
	if isBackofficeCall(ctx) {
		// The backoffice stands above the organizations: the endpoint ACL
		// decides who it is, not what its operator holds where it acts.
		return h.roleSnapshotNow(ctx, roleID)
	}
	grantable, err := h.grantableRoleIDs(ctx)
	if err != nil {
		return "", err
	}
	if !grantable[roleID] {
		return "", refusal(ctx, codes.PermissionDenied, errRoleAboveCaller.Error(),
			CodeRoleAboveCaller, "role", MsgRoleAboveCaller, nil)
	}
	return h.roleSnapshotNow(ctx, roleID)
}

// roleSnapshotNow is the role's snapshot as it reads now: what it carries
// from the deployed lock, or the wildcard marker.
func (h *AuthServiceHandler) roleSnapshotNow(ctx context.Context, roleID string) (string, error) {
	grants, err := h.roleGrants(ctx)
	if err != nil {
		return "", err
	}
	g := grants[roleID]
	if g.GetAllPermissions() {
		return encodeWildcardSnapshot(roleID), nil
	}
	return encodeRoleSnapshot(roleID, expandRoleGrant(g, h.Lock)), nil
}

// checkRoleWithinSnapshot is the accept half: the role about to be granted
// must be the same role, carrying nothing the snapshot did not.
//
// Narrower is fine — the inviter covered more than is now handed out. Wider is
// not, and neither is a different role under the same name.
//
// A wildcard snapshot holds while the role still grants all permissions,
// however far the lock has grown since: the inviter was checked against
// everything, and the role still means everything. A role that stopped being
// a wildcard is a different role, whatever it now lists.
func (h *AuthServiceHandler) checkRoleWithinSnapshot(ctx context.Context, roleID, snapshot string) error {
	within, err := h.roleWithinSnapshot(ctx, roleID, snapshot)
	if err != nil {
		return err
	}
	if !within {
		return refusal(ctx, codes.FailedPrecondition, errRoleMovedSinceInvite.Error(), CodeInviteRoleChanged, "", MsgInviteRoleChanged, nil)
	}
	return nil
}

// roleWithinSnapshot is checkRoleWithinSnapshot's predicate, for a caller
// that refuses in words of its own (an open registration policy,
// org_signup.go). An empty or unreadable snapshot is never within.
func (h *AuthServiceHandler) roleWithinSnapshot(ctx context.Context, roleID, snapshot string) (bool, error) {
	snapRole, snapPerms, ok := decodeRoleSnapshot(snapshot)
	if !ok || snapRole != roleID {
		return false, nil
	}
	grants, err := h.roleGrants(ctx)
	if err != nil {
		return false, err
	}
	g, known := grants[roleID]
	if known && snapPerms == nil {
		return g.GetAllPermissions(), nil
	}
	carried := expandRoleGrant(g, h.Lock)
	return known && carried != nil && allHeld(carried, snapPerms), nil
}

// encodeRoleSnapshot renders `<role id>:<sorted ids>`. Sorted so the same role
// always reads the same, which is what makes a stored value comparable by eye.
func encodeRoleSnapshot(roleID string, carried []int32) string {
	ids := append([]int32(nil), carried...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(int64(id), 10)
	}
	return roleID + ":" + strings.Join(parts, ",")
}

// wildcardSnapshot is the permission list of a role of all_permissions.
const wildcardSnapshot = "*"

// encodeWildcardSnapshot renders `<role id>:*`, the snapshot of a role of
// all_permissions.
func encodeWildcardSnapshot(roleID string) string {
	return roleID + ":" + wildcardSnapshot
}

// decodeRoleSnapshot parses encodeRoleSnapshot and encodeWildcardSnapshot; a
// wildcard decodes to nil perms. An empty or malformed value is not a snapshot
// (ok=false) — that includes every invitation made before the ceiling existed,
// which were never checked.
func decodeRoleSnapshot(s string) (roleID string, perms map[int32]bool, ok bool) {
	roleID, list, found := strings.Cut(s, ":")
	if !found || roleID == "" {
		return "", nil, false
	}
	if list == wildcardSnapshot {
		return roleID, nil, true
	}
	perms = map[int32]bool{}
	if list == "" {
		return roleID, perms, true
	}
	for _, part := range strings.Split(list, ",") {
		id, err := strconv.ParseInt(part, 10, 32)
		if err != nil {
			return "", nil, false
		}
		perms[int32(id)] = true
	}
	return roleID, perms, true
}

// backofficeCallKey marks a call of the backoffice's realm-wide methods
// (InviteToOrgAdmin, AddOrgMemberAdmin), set by the method itself once its
// gate passed (the endpoint ACL, held realm-wide). The backoffice stands above
// the organizations, and its operator is usually no member of the one it acts
// on, so the role ceiling — what the caller holds where it acts — does not
// bound it, as it does not bound AssignProductRole. The organization's plan
// and the catalogue still do.
type backofficeCallKey struct{}

func asBackofficeCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, backofficeCallKey{}, true)
}

func isBackofficeCall(ctx context.Context) bool {
	v, _ := ctx.Value(backofficeCallKey{}).(bool)
	return v
}

package handlers

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/wandering-compiler/sdk/go/lib/acllock"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// realmGrantsMock is adminAccountsMock (the caller's realm-wide grants, the
// accounts) with a role catalogue and the realm-wide grants AssignRealmRole
// and RevokeRealmRole write: "staff" carries nothing, "superadmin" is the
// realm's wildcard; "member" is held in an organization, "client-admin" is an
// organization's own, "deployer" an API-realm role.
type realmGrantsMock struct {
	*adminAccountsMock
	roles   map[string]*pb.Role
	held    map[string]bool // user/role, realm-wide
	written []string        // +user/role, -user/role (by)
	locked  []string
}

func (m *realmGrantsMock) GetRoleByName(_ context.Context, in *pb.GetRoleByNameReq, _ ...grpc.CallOption) (*pb.Role, error) {
	r, ok := m.roles[in.GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "no role")
	}
	return r, nil
}

func (m *realmGrantsMock) ListRoleGrants(context.Context, *pb.ListRoleGrantsReq, ...grpc.CallOption) (*pb.ListRoleGrantsResp, error) {
	return &pb.ListRoleGrantsResp{Grants: []*pb.RoleGrant{{RoleId: "role-staff"}, {RoleId: "role-super", AllPermissions: true}}}, nil
}

func (m *realmGrantsMock) AssignRoleToUser(_ context.Context, in *pb.AssignRoleToUserReq, _ ...grpc.CallOption) (*pb.AssignRoleToUserResp, error) {
	key := in.GetUserId() + "/" + in.GetRoleId()
	if in.GetOrgId() != "" {
		return nil, status.Error(codes.Internal, "a realm-wide grant written with an organization")
	}
	if m.held[key] {
		return nil, storeUniqueViolation("user_id")
	}
	m.held[key] = true
	m.written = append(m.written, "+"+key)
	return &pb.AssignRoleToUserResp{}, nil
}

func (m *realmGrantsMock) RevokeRoleFromUser(_ context.Context, in *pb.RevokeRoleFromUserReq, _ ...grpc.CallOption) (*pb.RevokeRoleFromUserResp, error) {
	key := in.GetUserId() + "/" + in.GetRoleId()
	if in.GetOrgId() != "" || !m.held[key] {
		return nil, status.Error(codes.NotFound, "no live realm-wide grant")
	}
	delete(m.held, key)
	m.written = append(m.written, "-"+key+" ("+in.GetRevokedBy()+")")
	return &pb.RevokeRoleFromUserResp{}, nil
}

// ListRealmSuperadmins: every live wildcard grant, a disabled account's too —
// the handler leaves those out.
func (m *realmGrantsMock) ListRealmSuperadmins(context.Context, *pb.ListRealmSuperadminsReq, ...grpc.CallOption) (*pb.ListRealmSuperadminsResp, error) {
	var keys []string
	for k := range m.held {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := &pb.ListRealmSuperadminsResp{}
	for _, k := range keys {
		user, role, _ := strings.Cut(k, "/")
		if role != "role-super" {
			continue
		}
		row := &pb.RealmSuperadminRow{UserId: user, RoleId: role}
		if u := m.users[user]; u != nil {
			row.DisabledAt = u.GetDisabledAt()
		}
		out.Grants = append(out.Grants, row)
	}
	return out, nil
}

func (m *realmGrantsMock) LockUsers(_ context.Context, in *pb.LockUsersReq, _ ...grpc.CallOption) (*pb.LockUsersResp, error) {
	m.locked = append(m.locked, in.GetIds()...)
	return &pb.LockUsersResp{}, nil
}

func realmRolesHandler(realmWide bool) (*AuthServiceHandler, *realmGrantsMock) {
	h, inner := newAdminAccounts(realmWide)
	for _, id := range []string{"u-ops", "u-alice", "u-bob"} {
		inner.users[id] = &pb.User{Id: id}
	}
	inner.users["u-off"] = &pb.User{Id: "u-off", DisabledAt: timestamppb.Now()}
	inner.users["u-gone"] = &pb.User{Id: "u-gone", DisabledAt: timestamppb.Now(), ErasedAt: timestamppb.Now()}
	inner.users["u-bot"] = &pb.User{Id: "u-bot", Kind: pb.AccountKind_BOT}
	m := &realmGrantsMock{adminAccountsMock: inner, held: map[string]bool{}, roles: map[string]*pb.Role{
		"staff":        {Id: "role-staff", Name: "staff"},
		"superadmin":   {Id: "role-super", Name: "superadmin", AllPermissions: true},
		"member":       {Id: "role-member", Name: "member", OrgScoped: true},
		"client-admin": {Id: "role-client", Name: "client-admin", OrgId: "org-acme"},
		"deployer":     {Id: "role-deployer", Name: "deployer", TokenType: pb.TokenType_TOKEN_TYPE_API},
	}}
	h.Query, h.Mutation = m, m
	h.Lock = &acllock.Lock{Permissions: map[string]int{
		"AUTH_AUTH_SERVICE_ASSIGN_REALM_ROLE": 1, "AUTH_AUTH_SERVICE_REVOKE_REALM_ROLE": 2,
	}}
	return h, m
}

// ops holds every permission the lock allocates: the wildcard is within the
// ceiling.
func opsHoldingEverything() context.Context {
	return withHeldPermissions(ctxWithCaller("u-ops"), "u-ops", 1, 2)
}

// The admin gives a realm-wide role to the picked accounts and takes it
// again; an account already as asked is left as it is, and the operator is
// recorded on the revocation.
func TestAssignRealmRole_GivesAndTakesARealmWideRole(t *testing.T) {
	h, m := realmRolesHandler(false)
	ops := ctxWithCaller("u-ops")
	resp, err := h.AssignRealmRole(ops, &pb.RealmRoleReq{Ids: []string{"u-alice", "u-bob"}, Role: "staff"})
	if err != nil || resp.GetChanged() != 2 || !m.held["u-alice/role-staff"] || !m.held["u-bob/role-staff"] {
		t.Fatalf("give: err = %v, changed %d, held %v", err, resp.GetChanged(), m.held)
	}
	if resp, err := h.AssignRealmRole(ops, &pb.RealmRoleReq{Ids: []string{"u-alice"}, Role: "staff"}); err != nil || resp.GetChanged() != 0 {
		t.Errorf("give again: err = %v, changed %d — want nothing changed", err, resp.GetChanged())
	}
	resp, err = h.RevokeRealmRole(ops, &pb.RealmRoleReq{Ids: []string{"u-alice", "u-ops"}, Role: "staff"})
	if err != nil || resp.GetChanged() != 1 || m.held["u-alice/role-staff"] || !m.held["u-bob/role-staff"] {
		t.Errorf("take: err = %v, changed %d, held %v — want alice's ended, ops (not holding it) skipped", err, resp.GetChanged(), m.held)
	}
	if !slices.Contains(m.written, "-u-alice/role-staff (u-ops)") {
		t.Errorf("written %v — want the revocation recorded with the operator", m.written)
	}
}

// Only a session-realm role held realm-wide, to a person's live account, by a
// signed-in operator acting realm-wide under the endpoint ACL and within the
// ceiling — each refusal writes nothing, giving and taking alike.
func TestRealmRoles_Refusals(t *testing.T) {
	req := func(role string, ids ...string) *pb.RealmRoleReq { return &pb.RealmRoleReq{Ids: ids, Role: role} }
	for _, c := range []struct {
		name string
		ctx  context.Context
		req  *pb.RealmRoleReq
		lock bool
		want codes.Code
		code string
	}{
		{"a role held in an organization", ctxWithCaller("u-ops"), req("member", "u-alice"), true, codes.InvalidArgument, CodeRealmRoleOrgHeld},
		{"an organization's own role", ctxWithCaller("u-ops"), req("client-admin", "u-alice"), true, codes.InvalidArgument, CodeRealmRoleOrgHeld},
		{"an API-realm role", ctxWithCaller("u-ops"), req("deployer", "u-alice"), true, codes.InvalidArgument, CodeRealmRoleMachine},
		{"an unknown role", ctxWithCaller("u-ops"), req("nope", "u-alice"), true, codes.InvalidArgument, CodeRealmRoleUnknown},
		{"a role above the operator", ctxWithCaller("u-ops"), req("superadmin", "u-alice"), true, codes.PermissionDenied, CodeRoleAboveCaller},
		{"no account picked", ctxWithCaller("u-ops"), req("staff"), true, codes.InvalidArgument, CodeEmptySelection},
		{"from inside an organization", ctxWithCallerInOrg("u1", "org-1"), req("staff", "u-alice"), true, codes.PermissionDenied, ""},
		{"not in the lock", ctxWithCaller("u-ops"), req("staff", "u-alice"), false, codes.PermissionDenied, ""},
		{"an API token", sessionCallerCtx("u-ops", ""), req("staff", "u-alice"), true, codes.PermissionDenied, CodeSessionRequired},
	} {
		for _, method := range []string{"AssignRealmRole", "RevokeRealmRole"} {
			h, m := realmRolesHandler(false)
			m.held["u-alice/role-staff"] = true
			if !c.lock {
				h.Lock = &acllock.Lock{Permissions: map[string]int{"AUTH_AUTH_SERVICE_SIGN_IN": 1}}
			}
			call := h.AssignRealmRole
			if method == "RevokeRealmRole" {
				call = h.RevokeRealmRole
			}
			_, err := call(c.ctx, c.req)
			if status.Code(err) != c.want || refusalCodeOf(err) != c.code || len(m.written) != 0 {
				t.Errorf("%s, %s: err = %v (%s), written %v — want %v %s and nothing written", method, c.name, err, refusalCodeOf(err), m.written, c.want, c.code)
			}
		}
	}
	// Accounts a role is not given to: refused before any of the picked is
	// written.
	for _, c := range []struct {
		name, id, code string
		want           codes.Code
	}{
		{"an unknown account", "u-nobody", CodeRealmRoleNoAccount, codes.NotFound},
		{"an erased account", "u-gone", CodeRealmRoleAccount, codes.FailedPrecondition},
		{"a machine account", "u-bot", CodeRealmRoleAccount, codes.FailedPrecondition},
	} {
		h, m := realmRolesHandler(false)
		_, err := h.AssignRealmRole(ctxWithCaller("u-ops"), &pb.RealmRoleReq{Ids: []string{"u-alice", c.id}, Role: "staff"})
		if status.Code(err) != c.want || refusalCodeOf(err) != c.code || len(m.written) != 0 {
			t.Errorf("%s: err = %v, written %v — want %v %s and nothing written", c.name, err, m.written, c.want, c.code)
		}
	}
	// A caller holding the method realm-wide may call it from inside one.
	h, m := realmRolesHandler(true)
	if _, err := h.AssignRealmRole(ctxWithCallerInOrg("u-ops", "org-1"), req("staff", "u-alice")); err != nil || !m.held["u-alice/role-staff"] {
		t.Errorf("realm-wide caller inside an organization: err = %v, held %v", err, m.held)
	}
}

// Taking the wildcard role is refused when no active account would be left
// holding one — a disabled holder does not count — after the holders are
// locked; taking it from one of two holders goes through.
func TestRevokeRealmRole_NeverTheLastWildcardHolder(t *testing.T) {
	h, m := realmRolesHandler(false)
	ops := opsHoldingEverything()
	for _, u := range []string{"u-ops", "u-alice", "u-off"} {
		m.held[u+"/role-super"] = true
	}
	if _, err := h.RevokeRealmRole(ops, &pb.RealmRoleReq{Ids: []string{"u-ops", "u-alice"}, Role: "superadmin"}); refusalCodeOf(err) != CodeLastAdmin || len(m.written) != 0 {
		t.Errorf("taking it from both active holders: err = %v, written %v — want %s and nothing written", err, m.written, CodeLastAdmin)
	}
	if !slices.Equal(m.locked, []string{"u-alice", "u-ops"}) {
		t.Errorf("locked %v — want the active holders, in id order", m.locked)
	}
	if _, err := h.RevokeRealmRole(ops, &pb.RealmRoleReq{Ids: []string{"u-alice"}, Role: "superadmin"}); err != nil || m.held["u-alice/role-super"] {
		t.Errorf("taking it from one of two: err = %v, held %v", err, m.held)
	}
	if _, err := h.RevokeRealmRole(ops, &pb.RealmRoleReq{Ids: []string{"u-ops"}, Role: "superadmin"}); refusalCodeOf(err) != CodeLastAdmin || !m.held["u-ops/role-super"] {
		t.Errorf("taking it from the last one: err = %v, held %v — want %s", err, m.held, CodeLastAdmin)
	}
	// Another wildcard holder keeps the realm administered.
	m.held["u-bob/role-super"] = true
	if _, err := h.RevokeRealmRole(ops, &pb.RealmRoleReq{Ids: []string{"u-ops"}, Role: "superadmin"}); err != nil || m.held["u-ops/role-super"] {
		t.Errorf("with another holder: err = %v, held %v", err, m.held)
	}
}

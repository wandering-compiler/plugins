package handlers

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/wandering-compiler/sdk/go/lib/acllock"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// addMemberMock is adminAccountsMock (an organization by its slug, the
// caller's realm-wide grants, the membership and grant writes) with the
// accounts to add, who is a member already, and a catalogue the ceiling can
// refuse: "member" carries nothing, "owner" is the organization's wildcard.
type addMemberMock struct {
	*adminAccountsMock
	members map[string]bool // user/org
	raced   bool            // AddOrgMembership meets a membership written since the read
}

func (m *addMemberMock) GetOrgMember(_ context.Context, in *pb.GetOrgMemberReq, _ ...grpc.CallOption) (*pb.GetOrgMemberResp, error) {
	if m.members[in.GetUserId()+"/"+in.GetOrgId()] {
		return &pb.GetOrgMemberResp{UserId: in.GetUserId()}, nil
	}
	return nil, status.Error(codes.NotFound, "not a member")
}

func (m *addMemberMock) AddOrgMembership(ctx context.Context, in *pb.AddOrgMembershipReq, opts ...grpc.CallOption) (*pb.AddOrgMembershipResp, error) {
	if m.raced {
		return nil, storeUniqueViolation("user_id")
	}
	if _, err := m.adminAccountsMock.AddOrgMembership(ctx, in, opts...); err != nil {
		return nil, err
	}
	return &pb.AddOrgMembershipResp{Membership: &pb.OrgMembership{Id: "ms-1", UserId: in.GetUserId(), OrgId: in.GetOrgId()}}, nil
}

func (m *addMemberMock) ListOrgScopedRoles(context.Context, *pb.ListOrgScopedRolesReq, ...grpc.CallOption) (*pb.ListOrgScopedRolesResp, error) {
	return &pb.ListOrgScopedRolesResp{Roles: []*pb.OrgScopedRole{{Id: "role-1", Name: "member"}, {Id: "role-owner", Name: "owner"}}}, nil
}

func (m *addMemberMock) ListOrgRoleRows(ctx context.Context, _ *pb.ListOrgRoleRowsReq, _ ...grpc.CallOption) (*pb.ListOrgRoleRowsResp, error) {
	return rowsFromScoped(m.ListOrgScopedRoles(ctx, &pb.ListOrgScopedRolesReq{}))
}

func (m *addMemberMock) ListRoleGrants(context.Context, *pb.ListRoleGrantsReq, ...grpc.CallOption) (*pb.ListRoleGrantsResp, error) {
	return &pb.ListRoleGrantsResp{Grants: []*pb.RoleGrant{{RoleId: "role-1"}, {RoleId: "role-owner", AllPermissions: true}}}, nil
}

func addMemberHandler(realmWide bool) (*AuthServiceHandler, *addMemberMock) {
	h, inner := newAdminAccounts(realmWide)
	inner.users["u-alice"] = &pb.User{Id: "u-alice", Email: "alice@acme.example"}
	inner.users["u-carol"] = &pb.User{Id: "u-carol", Email: "carol@acme.example"}
	inner.users["u-off"] = &pb.User{Id: "u-off", DisabledAt: timestamppb.Now()}
	inner.users["u-gone"] = &pb.User{Id: "u-gone", DisabledAt: timestamppb.Now(), ErasedAt: timestamppb.Now()}
	inner.users["u-bot"] = &pb.User{Id: "u-bot", Kind: pb.AccountKind_BOT}
	m := &addMemberMock{adminAccountsMock: inner, members: map[string]bool{"u-carol/org-acme": true}}
	h.Query, h.Mutation = m, m
	h.Lock = &acllock.Lock{Permissions: map[string]int{"AUTH_AUTH_SERVICE_ADD_ORG_MEMBER_ADMIN": 1}}
	return h, m
}

// The backoffice makes an existing account a member of the organization it
// names, with the role granted THERE — membership and org-scoped grant, as an
// accepted invitation writes them.
func TestAddOrgMemberAdmin_TheNamedOrganizationWithTheRoleThere(t *testing.T) {
	h, m := addMemberHandler(false)
	resp, err := h.AddOrgMemberAdmin(ctxWithCaller("ops"), &pb.AddOrgMemberAdminReq{Org: "acme", UserId: "u-alice", Role: "member"})
	if err != nil || resp.GetMembershipId() != "ms-1" {
		t.Fatalf("add: %v %v", resp, err)
	}
	if strings.Join(m.memberships, ",") != "org-acme/u-alice/member" || strings.Join(m.grants, ",") != "u-alice@org-acme:role-1" {
		t.Errorf("memberships %v, grants %v — want both in org-acme", m.memberships, m.grants)
	}
}

// Realm-wide and only under the endpoint ACL; the named organization, a
// person's live account not yet a member, and a role of the organization's
// catalogue within the operator's ceiling — each refusal writes nothing.
func TestAddOrgMemberAdmin_Refusals(t *testing.T) {
	req := func(user, role string) *pb.AddOrgMemberAdminReq {
		return &pb.AddOrgMemberAdminReq{Org: "acme", UserId: user, Role: role}
	}
	for _, c := range []struct {
		name  string
		ctx   context.Context
		req   *pb.AddOrgMemberAdminReq
		lock  bool
		raced bool
		want  codes.Code
		code  string
	}{
		{"from inside an organization", ctxWithCallerInOrg("u1", "org-1"), req("u-alice", "member"), true, false, codes.PermissionDenied, ""},
		{"not in the lock", ctxWithCaller("ops"), req("u-alice", "member"), false, false, codes.PermissionDenied, ""},
		{"no organization named", ctxWithCaller("ops"), &pb.AddOrgMemberAdminReq{UserId: "u-alice", Role: "member"}, true, false, codes.InvalidArgument, CodeOrganizationRequired},
		{"an unknown organization", ctxWithCaller("ops"), &pb.AddOrgMemberAdminReq{Org: "nope", UserId: "u-alice", Role: "member"}, true, false, codes.NotFound, CodeOrganizationUnknown},
		{"an unknown account", ctxWithCaller("ops"), req("u-nobody", "member"), true, false, codes.NotFound, CodeMemberAccountUnknown},
		{"a disabled account", ctxWithCaller("ops"), req("u-off", "member"), true, false, codes.FailedPrecondition, CodeMemberAccountDisabled},
		{"an erased account", ctxWithCaller("ops"), req("u-gone", "member"), true, false, codes.FailedPrecondition, CodeMemberAccountDisabled},
		{"a machine account", ctxWithCaller("ops"), req("u-bot", "member"), true, false, codes.FailedPrecondition, CodeMemberAccountMachine},
		{"a member already", ctxWithCaller("ops"), req("u-carol", "member"), true, false, codes.AlreadyExists, CodeAlreadyMember},
		{"a member since the read", ctxWithCaller("ops"), req("u-alice", "member"), true, true, codes.AlreadyExists, CodeAlreadyMember},
		{"a role the catalogue does not offer", ctxWithCaller("ops"), req("u-alice", "nope"), true, false, codes.InvalidArgument, CodeUnknownOrgRole},
	} {
		h, m := addMemberHandler(false)
		m.raced = c.raced
		if !c.lock {
			h.Lock = &acllock.Lock{Permissions: map[string]int{"AUTH_AUTH_SERVICE_SIGN_IN": 1}}
		}
		_, err := h.AddOrgMemberAdmin(c.ctx, c.req)
		if status.Code(err) != c.want || refusalCodeOf(err) != c.code || len(m.memberships) != 0 || len(m.grants) != 0 {
			t.Errorf("%s: err = %v (%s), memberships %v, grants %v — want %v %s and nothing written", c.name, err, refusalCodeOf(err), m.memberships, m.grants, c.want, c.code)
		}
	}
	// A caller holding the method realm-wide may call it from inside one.
	h, m := addMemberHandler(true)
	if _, err := h.AddOrgMemberAdmin(ctxWithCallerInOrg("ops", "org-1"), req("u-alice", "member")); err != nil || len(m.memberships) != 1 {
		t.Errorf("realm-wide caller inside an organization: err = %v, memberships %v", err, m.memberships)
	}
}

// The backoffice is not bound by its operator's role ceiling: a role above
// what the operator holds is granted (the endpoint ACL decides who is the
// backoffice).
func TestAddOrgMemberAdmin_NotBoundByTheRoleCeiling(t *testing.T) {
	h, m := addMemberHandler(false)
	if _, err := h.AddOrgMemberAdmin(ctxWithCaller("ops"), &pb.AddOrgMemberAdminReq{Org: "acme", UserId: "u-alice", Role: "owner"}); err != nil || len(m.memberships) != 1 || len(m.grants) != 1 {
		t.Fatalf("err = %v, memberships %v, grants %v — want the member added with the role", err, m.memberships, m.grants)
	}
}

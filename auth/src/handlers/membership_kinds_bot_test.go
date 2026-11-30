package handlers

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// A machine account's membership has a kind. Without one, an audience that
// admits only some kinds refused every request the bot made — the surface it
// was created on included. A named kind is held to what the operator may hand
// out, as an invitation's is; no kind is the operator's own, which they hold
// rather than hand out, so an audience whose `invites` leaves out its own
// kinds does not refuse it.
func TestKindOfBot(t *testing.T) {
	table := []audienceEntry{
		{name: "staff", kinds: []string{"staff"}, invites: []string{"client"}},
		{name: "client", kinds: []string{"client"}},
	}
	staff := []*pb.UserOrg{{OrgId: "org-acme", MembershipKind: "staff"}}
	client := []*pb.UserOrg{{OrgId: "org-acme", MembershipKind: "client"}}
	for name, tc := range map[string]struct {
		orgs []*pb.UserOrg
		kind string
		want string // the kind written; "!" = refused
	}{
		"staff name a client":             {staff, "client", "client"},
		"a client names staff":            {client, "staff", "!"},
		"a kind no audience admits":       {staff, "staf", "!"},
		"staff name none: their own":      {staff, "", "staff"},
		"a client names none: their own":  {client, "", "client"},
		"an outsider names none: no kind": {nil, "", ""},
		"an outsider names staff":         {nil, "staff", "staff"},
	} {
		h := &AuthServiceHandler{Query: &kindsQueryMock{orgs: tc.orgs}, audiences: table, audiencesRead: true}
		write, err := kindOfBot(context.Background(), h, "u1", "org-acme", &pb.CreateBotReq{Kind: tc.kind})
		if tc.want == "!" {
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("%s: err = %v, want PermissionDenied", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		add := &pb.AddOrgMembershipReq{}
		write(add)
		if add.GetKind() != tc.want {
			t.Errorf("%s: membership kind = %q, want %q", name, add.GetKind(), tc.want)
		}
	}
}

// CreateBot writes the kind onto the membership it adds, in the same unit.
func TestCreateBot_TheMembershipHasTheOperatorsKind(t *testing.T) {
	m := &botAdminMock{apiRoles: []*pb.ApiRealmRole{{Id: "role-api"}}}
	h := &AuthServiceHandler{Query: m, Mutation: m}
	prev := kindOfBot
	defer func() { kindOfBot = prev }()
	kindOfBot = func(context.Context, *AuthServiceHandler, string, string, *pb.CreateBotReq) (func(*pb.AddOrgMembershipReq), error) {
		return func(add *pb.AddOrgMembershipReq) { add.Kind = "staff" }, nil
	}
	if _, err := h.CreateBot(ctxWithCallerInOrg("admin-1", "org-1"), &pb.CreateBotReq{Email: "ci@example.com", RoleId: "role-api"}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if m.memberKind != "staff" {
		t.Errorf("the bot's membership kind = %q, want staff — a kind-filtered audience would refuse it", m.memberKind)
	}
}

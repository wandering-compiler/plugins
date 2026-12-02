package handlers

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wandering-compiler/sdk/go/lib/acllock"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// createOrgMock is realmInviteMock (the caller's realm-wide grants) with the
// organizations CreateOrganization writes; "acme" is taken.
type createOrgMock struct {
	*realmInviteMock
	created []string
}

func (m *createOrgMock) CreateOrganization(_ context.Context, in *pb.CreateOrganizationReq, _ ...grpc.CallOption) (*pb.CreateOrganizationResp, error) {
	if in.GetSlug() == "acme" {
		return nil, storeUniqueViolation("slug")
	}
	m.created = append(m.created, in.GetSlug()+"|"+in.GetName()+"|"+in.GetKind())
	return &pb.CreateOrganizationResp{Organization: &pb.Organization{Id: "org-" + in.GetSlug(), Slug: in.GetSlug(), Name: in.GetName()}}, nil
}

func createOrgHandler(realmWide bool) (*AuthServiceHandler, *createOrgMock) {
	h, inner := realmInviteHandler(realmWide)
	m := &createOrgMock{realmInviteMock: inner}
	h.Query, h.Mutation = m, m
	h.Lock = &acllock.Lock{Permissions: map[string]int{"AUTH_AUTH_SERVICE_CREATE_ORGANIZATION_ADMIN": 1}}
	return h, m
}

// The backoffice creates an organization through AuthMutation.CreateOrganization
// (OrganizationCreated) and joins nobody to it.
func TestCreateOrganizationAdmin_CreatesItWithNoMember(t *testing.T) {
	h, m := createOrgHandler(false)
	resp, err := h.CreateOrganizationAdmin(ctxWithCaller("ops"), &pb.CreateOrganizationAdminReq{Slug: "globex-2", Name: " Globex ", Kind: "company"})
	if err != nil || resp.GetId() != "org-globex-2" || resp.GetSlug() != "globex-2" {
		t.Fatalf("create: %v %v", resp, err)
	}
	if strings.Join(m.created, ",") != "globex-2|Globex|company" {
		t.Errorf("created %v — want the slug, the trimmed name and the kind", m.created)
	}
}

// A slug the paths and the W17-Org header carry as it is, a name, not one a
// live organization holds (AlreadyExists); realm-wide and only under the
// endpoint ACL — each refusal writes nothing.
func TestCreateOrganizationAdmin_Refusals(t *testing.T) {
	ok := func(slug string) *pb.CreateOrganizationAdminReq {
		return &pb.CreateOrganizationAdminReq{Slug: slug, Name: "Globex"}
	}
	for _, c := range []struct {
		name string
		ctx  context.Context
		req  *pb.CreateOrganizationAdminReq
		lock bool
		want codes.Code
		code string
	}{
		{"a duplicate slug", ctxWithCaller("ops"), ok("acme"), true, codes.AlreadyExists, CodeOrganizationSlugTaken},
		{"no slug", ctxWithCaller("ops"), ok(""), true, codes.InvalidArgument, CodeOrganizationSlugInvalid},
		{"capitals", ctxWithCaller("ops"), ok("Globex"), true, codes.InvalidArgument, CodeOrganizationSlugInvalid},
		{"a space", ctxWithCaller("ops"), ok("glo bex"), true, codes.InvalidArgument, CodeOrganizationSlugInvalid},
		{"a leading hyphen", ctxWithCaller("ops"), ok("-globex"), true, codes.InvalidArgument, CodeOrganizationSlugInvalid},
		{"a double hyphen", ctxWithCaller("ops"), ok("glo--bex"), true, codes.InvalidArgument, CodeOrganizationSlugInvalid},
		{"too long", ctxWithCaller("ops"), ok(strings.Repeat("a", 65)), true, codes.InvalidArgument, CodeOrganizationSlugInvalid},
		{"no name", ctxWithCaller("ops"), &pb.CreateOrganizationAdminReq{Slug: "globex", Name: "  "}, true, codes.InvalidArgument, CodeOrganizationNameMissing},
		{"from inside an organization", ctxWithCallerInOrg("u1", "org-1"), ok("globex"), true, codes.PermissionDenied, ""},
		{"not in the lock", ctxWithCaller("ops"), ok("globex"), false, codes.PermissionDenied, ""},
	} {
		h, m := createOrgHandler(false)
		if !c.lock {
			h.Lock = &acllock.Lock{Permissions: map[string]int{"AUTH_AUTH_SERVICE_SIGN_IN": 1}}
		}
		_, err := h.CreateOrganizationAdmin(c.ctx, c.req)
		if status.Code(err) != c.want || refusalCodeOf(err) != c.code || len(m.created) != 0 {
			t.Errorf("%s: err = %v (%s), created %v — want %v %s and nothing written", c.name, err, refusalCodeOf(err), m.created, c.want, c.code)
		}
	}
	// A caller holding the method realm-wide may call it from inside one.
	h, m := createOrgHandler(true)
	if _, err := h.CreateOrganizationAdmin(ctxWithCallerInOrg("ops", "org-1"), ok(strings.Repeat("a", 64))); err != nil || len(m.created) != 1 {
		t.Errorf("realm-wide caller inside an organization, a 64-character slug: err = %v, created %v", err, m.created)
	}
}

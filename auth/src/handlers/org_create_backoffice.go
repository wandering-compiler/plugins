package handlers

import (
	"context"
	"regexp"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file implements the `backoffice_organizations` feature: the backoffice
// creates an organization from the admin. Realm-wide and only under the
// endpoint ACL, like every backoffice method. The organization is written by
// AuthMutation.CreateOrganization, the statement a project's own provisioning
// calls, so OrganizationCreated reaches its subscribers the same way; nobody
// becomes a member of it.

// The sentences a person reads for its refusals. Mirrored into plugin.yaml by
// `make plugin-msgids-sync` (see errors.go).
//
//w17:msgid
const (
	MsgOrganizationSlugInvalid = "Use only lowercase letters, digits and single hyphens in the slug, starting and ending with a letter or digit."
	MsgOrganizationSlugTaken   = "An organization with this slug already exists. Choose another slug."
	MsgOrganizationNameMissing = "Enter the organization's name."
)

// The codes a client branches on for them.
const (
	CodeOrganizationSlugInvalid = "ORGANIZATION_SLUG_INVALID"
	CodeOrganizationSlugTaken   = "ORGANIZATION_SLUG_TAKEN"
	CodeOrganizationNameMissing = "ORGANIZATION_NAME_MISSING"
)

// orgSlugPattern is a slug the organization's path (`/auth/orgs/{org}/…`) and
// the W17-Org header carry as they are: lowercase letters and digits, words
// joined by single hyphens.
var orgSlugPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// orgSlugMaxLen is Organization.slug's column width.
const orgSlugMaxLen = 64

// CreateOrganizationAdmin creates the organization the request describes.
func (h *AuthServiceHandler) CreateOrganizationAdmin(ctx context.Context, req *pb.CreateOrganizationAdminReq) (*pb.CreateOrganizationAdminResp, error) {
	if _, err := callerUserID(ctx); err != nil {
		return nil, Unauthenticated(err)
	}
	if err := h.refuseBackofficeOrganizationsInsideOrg(ctx, "CreateOrganizationAdmin"); err != nil {
		return nil, err
	}
	slug := req.GetSlug()
	if len(slug) > orgSlugMaxLen || !orgSlugPattern.MatchString(slug) {
		return nil, refusal(ctx, codes.InvalidArgument, "CreateOrganizationAdmin: the slug is not lowercase letters, digits and single hyphens",
			CodeOrganizationSlugInvalid, "slug", MsgOrganizationSlugInvalid, nil)
	}
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, refusal(ctx, codes.InvalidArgument, "CreateOrganizationAdmin: the name is empty",
			CodeOrganizationNameMissing, "name", MsgOrganizationNameMissing, nil)
	}
	created, err := h.Mutation.CreateOrganization(ctx, &pb.CreateOrganizationReq{
		Slug: slug, Name: name, Kind: strings.TrimSpace(req.GetKind()),
	})
	if isUniqueConflict(err) {
		return nil, refusal(ctx, codes.AlreadyExists, "CreateOrganizationAdmin: a live organization holds the slug "+slug,
			CodeOrganizationSlugTaken, "slug", MsgOrganizationSlugTaken, nil)
	}
	if err != nil {
		return nil, err
	}
	org := created.GetOrganization()
	return &pb.CreateOrganizationAdminResp{Id: org.GetId(), Slug: org.GetSlug()}, nil
}

// refuseBackofficeOrganizationsInsideOrg is the backoffice's gate: from inside
// an organization only for a caller holding the method realm-wide — an
// organization's member creating organizations is the backoffice's business,
// not theirs — and only for a method the lock gates.
func (h *AuthServiceHandler) refuseBackofficeOrganizationsInsideOrg(ctx context.Context, method string) error {
	if orgID := scopeOrg(ctx); orgID != "" && !h.heldRealmWide(ctx, method) {
		return status.Error(codes.PermissionDenied,
			"backoffice_organizations: "+method+" is the backoffice's and acts realm-wide, not from inside an organization")
	}
	if !lockGatesCall(ctx, h.Lock, pb.AuthService_ServiceDesc.ServiceName, method) {
		return status.Error(codes.PermissionDenied, "backoffice_organizations: "+method+" needs the endpoint ACL — it is not in the lock")
	}
	return nil
}

package handlers

import (
	"context"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file is staged with `rbac`: the session's principal resolver reads the
// account's role grants, and those storage queries exist only with roles.
// Kept apart from auth_service.go, which every activation stages, so a
// project with rbac off still builds.

// init sets the single-realm defaults, unless api_token's file already set
// the realm-aware ones (api_token requires rbac, so both can be staged; init
// order between the two files must not matter).
func init() {
	if resolvePrincipal == nil {
		resolvePrincipal = resolvePrincipalSession
	}
	if callerRealmGrants == nil {
		callerRealmGrants = accountRoleGrants
	}
}

// accountRoleGrants is the default callerRealmGrants: with api_token off every
// caller is a session and every role of the account counts, as
// resolvePrincipalSession reads them. Named so a test reaches it even in a
// build where api_token's init() replaced the variable.
func accountRoleGrants(ctx context.Context, h *AuthServiceHandler, userID string, _ bool) ([]*pb.RoleGrant, error) {
	resp, err := h.Query.GetUserRoleGrants(ctx, &pb.GetUserRoleGrantsReq{UserId: userID})
	if err != nil {
		return nil, err
	}
	return resp.GetGrants(), nil
}

// resolvePrincipalSession is the default resolvePrincipal, named so a test
// reaches it even in a build where api_token's init() replaced the variable.
func resolvePrincipalSession(ctx context.Context, h *AuthServiceHandler, token string) (*authPrincipal, error) {
	hash := sha256Hex(token)
	resp, err := h.Query.GetUserByTokenWithPermissions(ctx, &pb.GetUserByTokenWithPermissionsReq{LegacyToken: token, TokenHash: hash})
	if err != nil {
		// With api_token off every token is a session.
		return nil, expiredTokenRefusal(err, func() (endedToken, error) {
			exp, err := h.Query.GetExpiredToken(ctx, &pb.GetExpiredTokenReq{LegacyToken: token, TokenHash: hash})
			return endedToken{
				expiresAt:       exp.GetExpiresAt(),
				revokedAt:       exp.GetRevokedAt(),
				kind:            pb.TokenType_TOKEN_TYPE_SESSION,
				thumbprint:      exp.GetDeviceThumbprint(),
				deviceRevokedAt: exp.GetDeviceRevokedAt(),
			}, err
		})
	}
	// A disabled account's tokens are revoked when it is disabled, but one
	// minted after that (a sign-in racing the disable) must not work either.
	if err := signInDisabledGate(resp.GetUser()); err != nil {
		return nil, err
	}
	// SESSION: with api_token off there is only one credential class, and
	// this is it. Stamping it rather than leaving the zero value keeps the
	// session-only rules (a team's grants) reading the same in both builds.
	userID := resp.GetUser().GetId()
	grants, err := h.Query.GetUserRoleGrants(ctx, &pb.GetUserRoleGrantsReq{UserId: userID})
	if err != nil {
		return nil, err
	}
	return &authPrincipal{
		userID:           userID,
		tokenID:          resp.GetTokenId(),
		realm:            pb.TokenType_TOKEN_TYPE_SESSION,
		grants:           grants.GetGrants(),
		deviceThumbprint: resp.GetDeviceThumbprint(),
		deviceRevokedAt:  resp.GetDeviceRevokedAt(),
		mcpOnly:          resp.GetMcpOnly(),
		steppedUpAt:      resp.GetSteppedUpAt(),
		user:             resp.GetUser(),
		legacyToken:      legacyPlaintext(token, resp.GetStoredTokenHash()),
	}, nil
}

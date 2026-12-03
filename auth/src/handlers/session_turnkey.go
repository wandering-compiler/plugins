package handlers

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// This file is staged with `authenticate_turnkey`, the feature that stages
// Logout and ListMySignInEvents: both call storage rpcs gated on it, so they
// cannot live in a file every activation stages.

// Logout revokes the caller's CURRENT session token — the base-tier
// counterpart to SignIn, available without the `devices` feature. It
// reads the authenticated principal (user_id) plus the session_token_id
// the gateway threaded in the auth envelope and revokes exactly that one
// SESSION token via RevokeSessionToken (ownership guarded in the mutation:
// id AND user_id; reason LOGOUT, the caller as revoked_by). The row stays.
// The raw bearer never reaches here — only the resolved session token id
// does, so it's always a session token (the DQL drops the token_type
// filter — that column is api_token-gated).
//
// Idempotent about the SESSION, not about the caller: a token that was already
// revoked still gets a clean success, because "this session is already gone" is
// nothing left to do.
//
// ⛔ A caller with NO resolvable session token — an API-token bearer, or a
// direct gRPC call — is REFUSED (FailedPrecondition), not waved through (since
// auth v0.1.0-rc.4). The reasoning for the refusal is at the branch
// itself; the short version is that "I was not told which session" is not
// idempotence.
//
// "Log out everywhere / other devices" is the `devices` feature's
// RevokeAllDevices, not this.
func (h *AuthServiceHandler) Logout(ctx context.Context, _ *pb.LogoutReq) (*pb.LogoutResp, error) {
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	tokenID := callerSessionTokenID(ctx)
	if tokenID == "" {
		// ⛔ REFUSED.
		//
		// An empty id means Logout does not know WHICH session to end. That is
		// not idempotence — idempotence is "this session is already gone, so
		// there is nothing to do", and the handler below says so by treating a
		// zero-row revoke as success. This is "I was not told which one", and
		// answering OK to that is a claim that is not true.
		//
		// What an OK would cost: a facade wrapping Logout whose VerifyRes
		// carries fields 1-3 (the trio documented as the shared contract) and
		// not field 4 answers every sign-out 200, the UI says "signed out", the
		// app drops the cookie — and the token keeps working until it expires.
		// Only a check that takes the token BEFORE signing out and tries it
		// after sees that; a check on the status code passes. On a shared or
		// stolen machine that is the difference between logged out and logged
		// in without it showing.
		//
		// The envelope cannot tell the two blank cases apart — AuthResp carries
		// no token type — so the refusal names both. An API-token bearer has no
		// session to end and was ALSO getting a false OK; RevokeApiToken is the
		// operation for that, and being told so beats being told nothing.
		return nil, status.Error(codes.FailedPrecondition,
			"logout: the request carries no session token id, so there is no session to end — "+
				"either the caller is an API-token bearer (use RevokeApiToken; an API token is not a session), "+
				"or the auth envelope reaching this handler is missing AuthResp.session_token_id (field 4), "+
				"which a hand-written facade VerifyRes must carry for logout to revoke anything")
	}
	if _, err := h.Mutation.RevokeSessionToken(ctx, &pb.RevokeSessionTokenReq{
		TokenId:    tokenID,
		UserId:     userID,
		TokenType:  pb.TokenType_TOKEN_TYPE_SESSION,
		Thumbprint: requestThumbprint(ctx),
	}); err != nil {
		// Already-revoked token (zero rows → NotFound) is an idempotent
		// logout success; anything else propagates.
		if e := notFoundOK(err); e != nil {
			return nil, e
		}
	}
	return &pb.LogoutResp{}, nil
}

// ListMySignInEvents returns the caller's own sign-in history: the attempts
// that reached their account, newest first, the latest 100. The account is
// the envelope's, never a request field, so nobody reads another's history
// here; an attempt that reached no account (user_id NULL) is nobody's to
// read but the operator's (the admin Sign-ins page).
func (h *AuthServiceHandler) ListMySignInEvents(ctx context.Context, _ *pb.ListMySignInEventsReq) (_ *pb.ListMySignInEventsResp, err error) {
	defer markReplaySafe(&err)
	userID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	resp, err := h.Query.ListUserSignInEvents(ctx, &pb.ListUserSignInEventsReq{UserId: userID})
	if err != nil {
		return nil, err
	}
	return &pb.ListMySignInEventsResp{Events: resp.GetEvents()}, nil
}

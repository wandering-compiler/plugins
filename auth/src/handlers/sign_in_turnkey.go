package handlers

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
	"github.com/wandering-compiler/plugins/auth/lib/passwordhash"
)

// This file is staged with `sign_in_turnkey`, which stages the SignIn rpc:
// SignIn and its second-factor seam name pb.SignInReq / pb.SignInResp, which
// an activation without the feature does not generate.

// signInMfaGate decides whether a second factor challenges this
// sign-in. thumbprint is the device key that signed it: a challenge records
// it, and only that key may complete the sign-in (VerifyMfa). Default (no `two_factor`): never — returns (nil, false,
// nil) so SignIn proceeds straight to token issuance.
// handlers/mfa.go overrides via init(): on a challenge it creates the
// MfaChallenge (emitting MfaChallengeRequested) and returns the
// mfa_required SignInResp + challenged=true so SignIn returns it
// WITHOUT issuing a token.
var signInMfaGate = func(ctx context.Context, h *AuthServiceHandler, user *pb.User, thumbprint string, deviceTrusted, public bool) (resp *pb.SignInResp, challenged bool, err error) {
	return nil, false, nil
}

// SignIn is the canonical email+password→bearer-token flow.
// Three steps in a fixed sequence with one opaque failure mode:
//
//  1. GetUserByEmail resolves the principal (and returns the
//     stored password hash).
//  2. PasswordHash.VerifyAndRotate compares against the plain
//     password, and when the stored hash is weaker than the current
//     settings (an older algorithm or cost) stores the same password
//     rehashed (rehashOnSignIn). Without it a project that raised its
//     hashing cost kept every existing account on the old one forever.
//  3. IssueToken mints the bearer token.
//
// Anti-enumeration: every failure path emits the same status.
// A failed rehash never fails the sign-in: the password was verified, and
// the next sign-in tries again.
//
// Every attempt appends one SignInEvent (method PASSWORD), the refusals too
// (signin_history.go); the row changes nothing the caller gets.
func (h *AuthServiceHandler) SignIn(ctx context.Context, req *pb.SignInReq) (_ *pb.SignInResp, err error) {
	attempt := beginSignIn(ctx, pb.SignInMethod_SIGN_IN_METHOD_PASSWORD)
	attempt.named(req.GetEmail())
	attempt.publicComputer = req.GetPublicComputer()
	defer func() { h.endSignIn(ctx, attempt, err) }()

	// The device key first: without a proof there is no token to issue, and
	// refusing before the lookup costs nothing and says nothing about the
	// address.
	thumbprint, err := mintThumbprint(ctx)
	if err != nil {
		return nil, err
	}
	userResp, err := h.Query.GetUserByEmail(ctx, h.userByEmailReq(req.GetEmail()))
	if err != nil {
		if status.Code(err) == codes.NotFound {
			attempt.outcome = pb.SignInOutcome_SIGN_IN_OUTCOME_UNKNOWN_ACCOUNT
		}
		// Anti-enumeration: a missing account must cost the same as a wrong
		// password. Without this, GetUserByEmail returns fast (no argon2) for a
		// non-existent user but the found path pays the ~argon2 derivation — a
		// timing oracle that enumerates valid emails. Run a throwaway verify so
		// the response time doesn't leak account existence. (The opaque
		// Unauthenticated code is already identical on both paths.)
		signInDummyVerify(h, req.GetPassword())
		return nil, UnauthenticatedSignIn(err)
	}
	user := userResp.GetUser()
	attempt.userID, attempt.account = user.GetId(), user

	// The guess budget, before the password: an attempt it refuses is never
	// checked, the right password included. Refused like a wrong password,
	// and as slowly, so the refusal tells nobody the account exists.
	if err := spendSignInBudget(ctx, h, user.GetId(), thumbprint); err != nil {
		signInDummyVerify(h, req.GetPassword())
		return nil, UnauthenticatedSignIn(err)
	}
	// A stored hash no algorithm can verify — a machine account's "!", an
	// erased account's placeholder — is refused by Verify at once, without a
	// derivation. Pay one anyway, so the time of the refusal does not tell
	// such an account's address apart from an unknown one or a wrong password.
	if !passwordhash.Verifiable(user.GetPasswordHash()) {
		signInDummyVerify(h, req.GetPassword())
		return nil, UnauthenticatedSignIn(errAuthnPasswordMismatch)
	}
	ok, _, _ := h.PasswordHash.VerifyAndRotate(user.GetPasswordHash(), req.GetPassword(), h.rehashOnSignIn(ctx, user))
	if !ok {
		return nil, UnauthenticatedSignIn(errAuthnPasswordMismatch)
	}
	resetSignInBudget(ctx, h, user.GetId(), thumbprint)

	// Disabled-account gate (user_admin feature; no-op otherwise).
	// Checked AFTER the password verify so a disabled account is
	// indistinguishable from a wrong password (same opaque
	// Unauthenticated) — a pre-password check would leak "this account
	// is disabled" to anyone who knows the email.
	// Machine accounts never sign in with a password. Checked beside the
	// disabled gate, after the password verify, so a bot is indistinguishable
	// from a wrong password (same opaque Unauthenticated).
	if err := signInBotGate(user); err != nil {
		return nil, UnauthenticatedSignIn(err)
	}
	if err := signInDisabledGate(user); err != nil {
		return nil, UnauthenticatedSignIn(err)
	}

	// Register the device the token will be bound to, so the 2FA gate can
	// make its new-device decision (and bind the challenge to this key). A revoked device is refused here, after
	// the password: only someone who knows it learns the device's state.
	dev, err := mintDevice(ctx, h, user.GetId(), thumbprint)
	attempt.deviceID = dev.id
	if err != nil {
		return nil, Unauthenticated(err)
	}

	// A public-computer sign-in does not lean on trust the device earned
	// before: whoever sits at a shared computer next may hold the password,
	// so the second factor is asked as for a new device, and the trust is
	// neither used nor renewed.
	trusted := dev.trusted && !attempt.publicComputer

	// Second-factor gate (two_factor feature; no-op otherwise). When it
	// raises a challenge it returns the mfa_required response and we
	// stop here WITHOUT issuing a token — VerifyMfa completes the login.
	// The challenge carries the public-computer choice to VerifyMfa.
	if resp, challenged, gErr := signInMfaGate(ctx, h, user, thumbprint, trusted, attempt.publicComputer); gErr != nil {
		return nil, Unauthenticated(gErr)
	} else if challenged {
		attempt.outcome = pb.SignInOutcome_SIGN_IN_OUTCOME_MFA_REQUIRED
		return resp, nil
	}

	// Trust is renewed for a device that already has it, never granted here:
	// reaching this line means no second factor was asked for — either the
	// device is trusted, or `two_factor` is off and there is no factor to
	// pass. Granting trust on the password alone would let every device that
	// ever signed in skip the factor once `two_factor_scope=new_devices` is
	// switched on. A device earns trust by passing VerifyMfa.
	var trustCutoff *timestamppb.Timestamp
	if trusted {
		trustCutoff = dev.trustCutoff
	}
	token, expiresAt, err := issueSession(ctx, h, attempt, user.GetId(), dev, trustCutoff)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	return &pb.SignInResp{
		UserId:         user.GetId(),
		Token:          token,
		PublicComputer: attempt.publicComputer,
		ExpiresAt:      expiresAt,
	}, nil
}

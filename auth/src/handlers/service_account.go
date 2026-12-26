package handlers

import (
	"context"
	"errors"
	"time"

	distxpb "github.com/wandering-compiler/sdk/go/pb/common/distx"
	"github.com/wandering-compiler/sdk/go/service/tx/distx"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
	"github.com/wandering-compiler/plugins/auth/lib/devicekey"
)

// errAuthnBotNoPassword is the internal reason a machine account was refused a
// password sign-in. It never reaches the caller: SignIn wraps every refusal in
// the same opaque Unauthenticated, so an address cannot be probed to learn it
// belongs to a bot.
var errAuthnBotNoPassword = errors.New("machine account: password sign-in is not available")

// This file implements the `service_account` feature — MACHINE accounts.
//
// A bot is an ordinary user row with `kind = BOT`: same tables, same role
// grant (and org membership, where the realm has organizations), same token
// machinery. What differs is that it
// cannot sign in with a password and that an admin may mint a token FOR it —
// two halves of one property, and the reason both live here.
//
// ⚠️ Why a machine account is not just "a user whose password nobody knows".
// An API token's permissions are the INTERSECTION with its owner's, so a bot
// with one narrow role is a CEILING: a leaked token cannot outgrow the
// account, because the account cannot do more. For a human owner the same rule
// is only a limit — the token can still do anything that person can. That is
// what makes "CI holds a credential" safe to offer at all.
//
// Staged ONLY when the activation enables `service_account` (plugin.yaml maps
// the feature to this file). With the feature off it is not staged, the
// sign-in bot gate keeps its no-op default, and `User.kind` is not emitted —
// which is why the always-compiled handlers reach it through the seam below
// and never name the field.
func init() {
	serviceAccountStaged = true // see feature_marks.go
	countedBots = func(r *pb.CountUsersResp) int64 { return r.GetBots() }
	isBotAccount = func(user *pb.User) bool { return user.GetKind() == pb.AccountKind_BOT }
	signInBotGate = func(user *pb.User) error {
		if user.GetKind() == pb.AccountKind_BOT {
			return errAuthnBotNoPassword
		}
		return nil
	}
	signInOutcomeRules = append(signInOutcomeRules,
		outcomeRule{errAuthnBotNoPassword, pb.SignInOutcome_SIGN_IN_OUTCOME_MACHINE_ACCOUNT})
}

// errNotABotAccount is the refusal for minting a token against a person.
var errNotABotAccount = errors.New("api tokens may only be minted for machine accounts")

// The refusals when a realm with organizations is called with none selected.
var (
	errSelectOrgForToken = status.Error(codes.FailedPrecondition,
		"select an organization — a token is minted for a machine account inside one")
	errSelectOrgForBots = status.Error(codes.FailedPrecondition,
		"select an organization — machine accounts belong to one")
)

// IssueBotToken mints an API token FOR another account, and only for a machine
// one.
//
// ⚠️ THE TARGET CHECK IS THE FEATURE. Everything else here is CreateApiToken
// with a different owner — and that difference is exactly what makes this the
// only endpoint in the plugin that hands out a credential for somebody else.
// Without the check it is a primitive for acting as any user, which no amount
// of UI filtering would take back: a dropdown that offers only bots is not a
// control, it is a default.
//
// Refused with PermissionDenied rather than InvalidArgument: the caller may
// name a real account and still not be allowed to mint for it, which is an
// authorisation answer, not a malformed request.
//
// The token is bound to the machine account's key (public_key), and the
// account has exactly ONE (device/bot-one-key): its first token registers
// the key as the account's device, every later token must name the same key
// — the account's replicas share it — and another key is refused
// (BOT_KEY_MISMATCH) while the account's device is live. Replacing the key is
// revoking that device (the admin Devices page), then issuing with the new
// one. The operator's own device is recorded as the token's approver.
//
// Recorded in the sign-in history (method BOT_TOKEN), one row whatever the
// outcome; the row names the machine account only once it is known to be one
// the operator may mint for, so a refused probe of another account writes no
// account onto that account's history.
func (h *AuthServiceHandler) IssueBotToken(ctx context.Context, req *pb.IssueBotTokenReq) (_ *pb.IssueBotTokenResp, err error) {
	if err := h.refuseMachineAccounts(); err != nil {
		return nil, err
	}
	callerID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	attempt := beginKeyedMint(ctx, pb.SignInMethod_SIGN_IN_METHOD_BOT_TOKEN)
	defer func() { h.endSignIn(ctx, attempt, err) }()
	// A credential is minted only by a signed-in person, as CreateApiToken
	// and CliAuthorize require: an API token — the bot's own, or an
	// operator's on an API-realm role that may call this — must not mint
	// further machine tokens (api_token/derived-token-not-wider).
	if err := requireSessionCaller(ctx); err != nil {
		return nil, err
	}
	target := req.GetUserId()
	if target == "" {
		return nil, status.Error(codes.InvalidArgument, "user_id is required")
	}

	bot, err := h.operableBot(ctx, target)
	if err != nil {
		return nil, err
	}

	// A disabled machine account gets no token: Authenticate would refuse it
	// anyway, and the admin should hear why instead of receiving a dead one.
	// After the ceiling, so an operator who may not act as the bot does not
	// learn its state either.
	attempt.userID, attempt.account = bot.GetId(), bot
	attempt.named(bot.GetEmail())
	if err := signInDisabledGate(bot); err != nil {
		attempt.outcome = pb.SignInOutcome_SIGN_IN_OUTCOME_ACCOUNT_DISABLED
		return nil, refusal(ctx, codes.FailedPrecondition, "machine account is disabled; enable it first", CodeBotDisabled, "", MsgBotDisabled, nil)
	}
	extras, err := h.checkTokenMint(ctx, req)
	if err != nil {
		return nil, err
	}
	if req.GetPublicKey() == "" {
		return h.issueBotBearerToken(ctx, attempt, callerID, req, extras)
	}
	key, err := parseTokenKey(ctx, req.GetPublicKey())
	if err != nil {
		return nil, err
	}
	attempt.thumbprint = key.Thumbprint

	expiresAt, err := h.apiTokenExpiry(ctx, req.GetExpiresAt())
	if err != nil {
		return nil, err
	}

	// The account's key, the token, its narrowing and the history row are ONE
	// unit, and this is the sharpest reason in this file for a transaction.
	//
	// Minted first and narrowed after, a failure partway leaves a LIVE token
	// with a partial subset — or with none, which the resolver reads as
	// `all_permissions` (applyTokenSubset only narrows when the subset is
	// non-empty). So a caller who asked for a narrow credential, and got an
	// error back, could be leaving behind a WIDER one than they asked for,
	// believing nothing happened.
	//
	// Rolled back together, the failure means what the caller was told. And
	// the one-key check holds only inside it: the account row is locked
	// first, so a concurrent first token with another key waits, then reads
	// the key this one registered.
	var token, tokenID string
	err = h.inTx(ctx, func(txCtx context.Context) error {
		// The ceiling on acting as the machine account, again under the
		// organization's lock: operableBot read it outside this transaction.
		txCtx, err := h.underBotOrgLock(txCtx)
		if err != nil {
			return err
		}
		if err := h.checkMayActAsBot(txCtx, target); err != nil {
			return err
		}
		dev, err := h.machineKeyDevice(txCtx, attempt, target, key)
		if err != nil {
			return err
		}
		approver, err := h.approverDevice(txCtx, callerID)
		if err != nil {
			return err
		}
		token, tokenID, err = h.issueApiTokenTx(txCtx, attempt, target, req.GetName(), req.GetPermissionSubset(), extras, expiresAt, dev, approver)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &pb.IssueBotTokenResp{Token: token, TokenId: tokenID, ExpiresAt: expiresAt, DeviceId: key.Thumbprint}, nil
}

// maxBotBearerTTL is the furthest a bearer token's expiry may lie ahead
// (device/bot-bearer): a credential that works without a key must end, and
// rotating once a year is the least that keeps "forgot to" survivable.
const maxBotBearerTTL = 366 * 24 * time.Hour

// MsgBearerExpiryTooFar is what a person reads for a bearer token's expiry
// beyond maxBotBearerTTL.
//
//w17:msgid
const MsgBearerExpiryTooFar = "A token without a key must expire within a year. Choose an earlier date."

// botBearerExpiry decides when a bearer token expires: as apiTokenExpiry
// does, except that "never" is not an answer — the deployment's default of 0
// becomes defaultAPITokenTTLHours — and no expiry may lie beyond
// maxBotBearerTTL.
func (h *AuthServiceHandler) botBearerExpiry(ctx context.Context, requested *timestamppb.Timestamp) (*timestamppb.Timestamp, error) {
	exp, err := h.apiTokenExpiry(ctx, requested)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if exp == nil {
		return timestamppb.New(now.Add(time.Duration(defaultAPITokenTTLHours) * time.Hour)), nil
	}
	if exp.AsTime().After(now.Add(maxBotBearerTTL)) {
		if requested == nil {
			// The deployment's default is longer than a bearer token may live:
			// the ceiling, not a refusal the operator cannot act on.
			return timestamppb.New(now.Add(maxBotBearerTTL)), nil
		}
		return nil, refusal(ctx, codes.InvalidArgument,
			"expires_at "+exp.AsTime().UTC().Format(time.RFC3339)+" is more than a year ahead; a bearer token must expire within one",
			"TOKEN_EXPIRY_TOO_FAR", "expires_at", MsgBearerExpiryTooFar, nil)
	}
	return exp, nil
}

// issueBotBearerToken is IssueBotToken without a key (device/bot-bearer),
// once every authorization check passed: a token bound to no device, flagged
// `bearer`, with the bot-bearer prefix and an expiry, its narrowing and the
// history row in one transaction — the reason IssueBotToken gives for one
// holds here unchanged. The operator's device is the approver.
func (h *AuthServiceHandler) issueBotBearerToken(ctx context.Context, attempt *signInAttempt, callerID string, req *pb.IssueBotTokenReq, extras []tokenMintWrite) (*pb.IssueBotTokenResp, error) {
	expiresAt, err := h.botBearerExpiry(ctx, req.GetExpiresAt())
	if err != nil {
		return nil, err
	}
	target := req.GetUserId()
	var token, tokenID string
	err = h.inTx(ctx, func(txCtx context.Context) error {
		// As IssueBotToken's keyed transaction: the ceiling again, under the
		// organization's lock.
		txCtx, err := h.underBotOrgLock(txCtx)
		if err != nil {
			return err
		}
		if err := h.checkMayActAsBot(txCtx, target); err != nil {
			return err
		}
		approver, err := h.approverDevice(txCtx, callerID)
		if err != nil {
			return err
		}
		var hash string
		token, hash, err = newBotBearerToken()
		if err != nil {
			return err
		}
		creator, _ := callerUserID(txCtx)
		// IssueApiToken, not a statement of its own: ApiTokenCreated has one
		// emit site. No device, and the bearer flag only this file can set.
		issued, err := h.Mutation.IssueApiToken(txCtx, &pb.IssueApiTokenReq{
			UserId:             target,
			Name:               req.GetName(),
			TokenType:          pb.TokenType_TOKEN_TYPE_API,
			ExpiresAt:          expiresAt,
			TokenHash:          hash,
			ApprovedByDeviceId: approver,
			Thumbprint:         requestThumbprint(txCtx),
			CreatedBy:          creator,
			Bearer:             true,
		})
		if err != nil {
			return err
		}
		tokenID = issued.GetToken().GetId()
		for _, perm := range req.GetPermissionSubset() {
			if _, err := h.Mutation.AddTokenPermission(txCtx, &pb.AddTokenPermissionReq{
				TokenId:      tokenID,
				PermissionId: perm,
			}); err != nil {
				return err
			}
		}
		if err := writeTokenMint(txCtx, extras, tokenID); err != nil {
			return err
		}
		return h.recordSignInOK(txCtx, attempt, target, signInDevice{})
	})
	if err != nil {
		return nil, err
	}
	return &pb.IssueBotTokenResp{Token: token, TokenId: tokenID, ExpiresAt: expiresAt, Bearer: true}, nil
}

// machineKeyLabel labels a machine account's device: one key for every token
// and replica of the account, so no token's name.
const machineKeyLabel = "Machine account key"

// machineKeyDevice is the machine account's one device for key, on txCtx
// (device/bot-one-key): the account row is locked (LockMachineAccount), its
// live key read (ListMachineKeys), and another live key refuses the mint
// (BOT_KEY_MISMATCH); the same key — or none yet — registers or finds the
// device as a person's API token does (registerKeyDevice, which refuses a
// revoked one).
func (h *AuthServiceHandler) machineKeyDevice(txCtx context.Context, a *signInAttempt, botID string, key devicekey.Key) (signInDevice, error) {
	if _, err := h.Query.LockMachineAccount(txCtx, &pb.LockMachineAccountReq{UserId: botID}); err != nil {
		return signInDevice{}, err
	}
	keys, err := h.Query.ListMachineKeys(txCtx, &pb.ListMachineKeysReq{UserId: botID})
	if err != nil {
		return signInDevice{}, err
	}
	for _, k := range keys.GetKeys() {
		if k.GetThumbprint() != key.Thumbprint {
			return signInDevice{}, refusal(txCtx, codes.FailedPrecondition,
				"the machine account already has another key; its replicas share one key, and replacing it means revoking the account's device first",
				CodeBotKeyMismatch, "public_key", MsgBotKeyMismatch, nil)
		}
	}
	return h.registerKeyDevice(txCtx, a, botID, key, machineKeyLabel)
}

// botOrgs is what a realm WITH organizations adds to machine accounts: each
// belongs to one, is listed and served only there, and holds its role inside
// it. Installed by service_account_org.go, which is staged only when both
// `service_account` and `org_membership` are on (plugin.yaml,
// `go_files_combined`) — this file cannot name the membership calls itself,
// they do not exist without org_membership.
//
// Nil in a realm WITHOUT organizations — one organization, the owner of the
// software (a platform's own backoffice). There a machine
// account is the realm's: created with a realm-wide grant, listed with every
// other machine account, and minted for by any operator who may mint at all.
var botOrgs *botOrgScope

// kindOfBot checks the kind of membership a new machine account joins with
// and returns what writes it onto the membership; set by
// membership_kinds_bot.go (service_account + org_membership +
// membership_kinds), nil without it — then a membership has no kind.
var kindOfBot func(ctx context.Context, h *AuthServiceHandler, operatorID, orgID string, req *pb.CreateBotReq) (membershipWrite, error)

// membershipWrite writes onto the membership a new machine account joins with
// (org_membership's add request). It is opaque here because this file is staged
// in a realm without organizations too, where that type does not exist: a
// file staged by service_account alone names nothing org_membership gates.
type membershipWrite func(membership any)

// errBotOrgScopeMissing is the refusal when a build has organizations but not
// the code that scopes machine accounts to them — see orgMembershipStaged.
var errBotOrgScopeMissing = status.Error(codes.Internal,
	"machine accounts: this build has organizations but not their scoping (service_account_org.go) — refusing rather than serving every organization's machine accounts")

// botOrgScopeOrNil returns the org scope, nil for a realm without
// organizations — and refuses a build that has organizations but no scope.
func botOrgScopeOrNil() (*botOrgScope, error) {
	if botOrgs == nil && orgMembershipStaged {
		return nil, errBotOrgScopeMissing
	}
	return botOrgs, nil
}

type botOrgScope struct {
	// active is the organization the caller acts in; an error when none is
	// selected, which every caller refuses.
	active func(ctx context.Context) (string, error)
	// enroll makes the new account a member of orgID and grants it roleID
	// there, inside the caller's transaction. writeKind, when not nil, writes
	// the membership's kind (membership_kinds) onto the membership it adds.
	enroll func(txCtx context.Context, h *AuthServiceHandler, userID, roleID, orgID string, writeKind membershipWrite) error
	// accounts lists the members of the caller's organization.
	accounts func(ctx context.Context, h *AuthServiceHandler) ([]*pb.User, error)
	// isMember reports whether userID is a member of the caller's organization.
	isMember func(ctx context.Context, h *AuthServiceHandler, userID string) (bool, error)
	// isMemberOf reports whether userID is a member of orgID.
	isMemberOf func(ctx context.Context, h *AuthServiceHandler, userID, orgID string) (bool, error)
	// lock takes orgID's row lock inside the caller's transaction — the one
	// every change to who holds what in the organization takes first
	// (withOrgLock) — and answers txCtx marked as under it, as withOrgLock
	// marks its own: the ceiling re-checked there reads the caller's grants
	// as they are now (heldNow).
	lock func(h *AuthServiceHandler, txCtx context.Context, orgID string) (context.Context, error)
}

// botOrgKey marks a context whose machine-account calls act in a NAMED
// organization rather than the caller's active one: the admin's realm-wide
// methods (admin_accounts) set it, having resolved the organization and
// passed their own gate — an operator acting realm-wide is in no
// organization. Nothing a request carries can set it.
type botOrgKey struct{}

// withBotOrg is ctx acting in orgID for the machine-account calls.
func withBotOrg(ctx context.Context, orgID string) context.Context {
	return context.WithValue(ctx, botOrgKey{}, orgID)
}

// botOrgIn is the organization a machine-account call acts in: the named one
// (withBotOrg), else the caller's active one.
func botOrgIn(ctx context.Context, orgs *botOrgScope) (string, error) {
	if orgID, ok := ctx.Value(botOrgKey{}).(string); ok {
		return orgID, nil
	}
	return orgs.active(ctx)
}

// underBotOrgLock is the start of a machine-account transaction whose
// authorization rests on roles: where the realm has organizations it takes the
// caller's organization's lock, so a role change there (SetBotRoles, an edit
// of the role) comes before or after this transaction, not between the
// ceiling it is about to re-check and its write. Without organizations there
// is nothing to lock. A caller with no active organization was refused before
// the transaction (operableBot, CreateBot); here that refuses too, rather than
// re-checking with no lock. It answers the context the transaction goes on
// in: under the lock, marked so (orgLockKey) — every ceiling checked on it
// judges the caller's grants as they are now, not as the request resolved them.
func (h *AuthServiceHandler) underBotOrgLock(txCtx context.Context) (context.Context, error) {
	orgs, err := botOrgScopeOrNil()
	if err != nil || orgs == nil || orgs.lock == nil {
		return txCtx, err
	}
	orgID, err := botOrgIn(txCtx, orgs)
	if err != nil {
		return nil, err
	}
	return orgs.lock(h, txCtx, orgID)
}

// createBotUserTx creates the machine account and its grant — and, where the
// realm has organizations, its membership. Kept together so one transaction
// can hold them; this is about all of them or none.
func (h *AuthServiceHandler) createBotUserTx(txCtx context.Context, email, orgID, roleID string, writeKind membershipWrite) (string, error) {
	// The operator and their device, for BotCreated.
	operator, _ := callerUserID(txCtx)
	req := &pb.CreateBotUserReq{Email: email, EmailKey: h.emailKeyFor(email), CreatedBy: operator, Thumbprint: requestThumbprint(txCtx)}
	created, err := h.Mutation.CreateBotUser(txCtx, req)
	if err != nil {
		return "", err
	}
	userID := created.GetUser().GetId()
	orgs, err := botOrgScopeOrNil()
	if err != nil {
		return "", err
	}
	if orgs != nil {
		if err := orgs.enroll(txCtx, h, userID, roleID, orgID, writeKind); err != nil {
			return "", err
		}
		return userID, nil
	}
	// A realm without organizations: the grant is realm-wide, which is where
	// every role of such a realm applies.
	if _, err := h.Mutation.AssignRoleToUser(txCtx, &pb.AssignRoleToUserReq{
		UserId: userID, RoleId: roleID,
	}); err != nil {
		return "", err
	}
	return userID, nil
}

// init installs the decorator that BROADCASTS what kind of account is
// calling, so authorization rules outside this plugin can act on it.
func init() {
	scopeDecorators = append(scopeDecorators, labelMachineAccount)
}

// AccountKindLabel is the label a BOT principal carries. A project reads it
// through the ordinary `w17-label-<name>` plumbing, so a hand-written
// business rule can say "machines only" without querying this plugin.
const AccountKindLabel = "account_kind"

// AccountKindBot is the only value ever stamped.
//
// Only bots are labelled, and that asymmetry is the safety property: a rule
// written as "refuse unless the label says bot" fails CLOSED. If this
// decorator stops running, or the label is dropped somewhere on the way, the
// answer becomes "not a bot" and the guarded endpoint refuses — rather than
// waving through every caller because a string went missing.
const AccountKindBot = "bot"

// labelMachineAccount stamps the calling principal's account kind.
//
// A lookup failure is NOT fatal: it leaves the label unset, which denies. The
// alternative — failing Authenticate — would take the whole console down on a
// single unreadable row, and the conservative answer is already available.
func labelMachineAccount(ctx context.Context, h *AuthServiceHandler, userID string, _, _, labels map[string]string) error {
	resp, err := h.Query.GetUser(ctx, &pb.GetUserReq{UserId: userID})
	if err != nil {
		return nil
	}
	if resp.GetKind() == pb.AccountKind_BOT {
		labels[AccountKindLabel] = AccountKindBot
	}
	return nil
}

// errRoleNotForBots is the refusal when an operator names a role a machine
// account cannot usefully hold.
var errRoleNotForBots = errors.New("that role belongs to the session realm — a machine account cannot use it")

// CreateBot provisions a machine account and grants it its role in ONE call.
//
// The role is not optional and not a second step. A bot with no role can hold
// a token that resolves to nothing, and the operator discovers that when CI
// fails rather than here — so the endpoint that creates the account is the one
// that gives it its rights.
//
// The role is re-checked against the API realm SERVER-side. ListBotRoles
// already offers only those, but an endpoint that trusts the list its own UI
// rendered is trusting the caller: this one takes a role id from the wire.
func (h *AuthServiceHandler) CreateBot(ctx context.Context, req *pb.CreateBotReq) (*pb.CreateBotResp, error) {
	if err := h.refuseMachineAccounts(); err != nil {
		return nil, err
	}
	operatorID, err := callerUserID(ctx)
	if err != nil {
		return nil, Unauthenticated(err)
	}
	if req.GetEmail() == "" {
		return nil, refusal(ctx, codes.InvalidArgument, "email is required", CodeBotEmailRequired, "email", MsgBotEmailRequired, nil)
	}
	if err := refuseReservedEmail(ctx, req.GetEmail()); err != nil {
		return nil, err
	}
	if req.GetRoleId() == "" {
		return nil, refusal(ctx, codes.InvalidArgument, "role_id is required — a bot with no role holds a token that does nothing", CodeBotRoleRequired, "role_id", MsgBotRoleRequired, nil)
	}

	allowed, err := h.Query.ListApiRealmRoles(ctx, &pb.ListApiRealmRolesReq{})
	if err != nil {
		return nil, err
	}
	if !containsRole(allowed.GetRoles(), req.GetRoleId()) {
		return nil, refusal(ctx, codes.InvalidArgument, errRoleNotForBots.Error(), CodeRoleNotForBots, "role_id", MsgRoleNotForBots, nil)
	}
	// Not above the operator. A bot is the sharpest place for this rule: its
	// token acts with the role's permissions, so a role above the operator's
	// own would be a credential for what they themselves may not do — an
	// administrator who may not push minting a machine that can.
	if _, err := h.checkMayGrantRole(ctx, req.GetRoleId()); err != nil {
		return nil, err
	}

	// Where the realm has organizations, the one the account joins comes from
	// the CALLER's active scope, never from the request. The client already
	// had to select one to get here, and taking an id off the wire would let
	// an operator provision a machine account into a company they are not
	// acting in.
	orgs, err := botOrgScopeOrNil()
	if err != nil {
		return nil, err
	}
	var orgID string
	if orgs != nil {
		var orgErr error
		if orgID, orgErr = botOrgIn(ctx, orgs); orgErr != nil {
			return nil, refusal(ctx, codes.FailedPrecondition,
				"select an organization before creating a machine account — its role is granted inside one",
				CodeOrganizationRequired, "", MsgSelectOrgForBots, nil)
		}
	}
	// The kind of membership it joins with (membership_kinds). Without one, an
	// audience that admits only some kinds refuses every request the bot
	// makes, the very surface it was created on included.
	var writeKind membershipWrite
	if orgs != nil && kindOfBot != nil {
		if writeKind, err = kindOfBot(ctx, h, operatorID, orgID, req); err != nil {
			return nil, err
		}
	}

	// The account, its membership (where there are organizations) and its
	// grant are ONE unit.
	//
	// Run apart, a failure after the first leaves an orphan bot: no
	// membership, so no organization to infer and an empty permission set —
	// and the address is now TAKEN by the unique index, so the operator's
	// retry fails on a conflict with an account they were told was never
	// created. The comment below already explains why the order
	// matters; a transaction is what makes the order survive a failure.
	var tx *distx.TxHandle
	txCtx := ctx
	if h.DistTx != nil {
		if tx, txCtx, err = distx.Begin(ctx, h.DistTx, &distxpb.BeginRequest{ConnectionName: h.Connection}); err != nil {
			return nil, err
		}
	}
	// The ceiling on the role, again under the organization's lock: an edit of
	// the role at the same moment comes before or after the grant, not between
	// the check above and it.
	txCtx, err = h.underBotOrgLock(txCtx)
	if err == nil {
		_, err = h.checkMayGrantRole(txCtx, req.GetRoleId())
	}
	var userID string
	if err == nil {
		// Normalized as every other account's address, so the unique index
		// sees one address in one spelling.
		userID, err = h.createBotUserTx(txCtx, normalizeEmail(req.GetEmail()), orgID, req.GetRoleId(), writeKind)
	}
	if err != nil {
		if tx != nil {
			_ = tx.Rollback(ctx)
		}
		return nil, err
	}
	if tx != nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
	}
	return &pb.CreateBotResp{UserId: userID}, nil
}

func containsRole(roles []*pb.ApiRealmRole, id string) bool {
	for _, r := range roles {
		if r.GetId() == id {
			return true
		}
	}
	return false
}

// ListBots returns the machine accounts for an operator's directory.
func (h *AuthServiceHandler) ListBots(ctx context.Context, _ *pb.ListBotsReq) (_ *pb.ListBotsResp, err error) {
	defer markReplaySafe(&err)
	if _, err := callerUserID(ctx); err != nil {
		return nil, Unauthenticated(err)
	}
	// ⚠️ Where the realm has organizations, the caller's is REQUIRED, and the
	// reason is a leak: `User` is not an org-scoped model — a person belongs to
	// several — so scope does not narrow this list on its own. Without the
	// filter the answer is every machine account on the deployment, and one
	// company's operator sees another's. A realm without organizations is one,
	// and the list is all of its machine accounts.
	orgs, err := botOrgScopeOrNil()
	if err != nil {
		return nil, err
	}
	var accounts []*pb.User
	if orgs != nil {
		members, err := orgs.accounts(ctx, h)
		if err != nil {
			return nil, err
		}
		accounts = members
	} else {
		resp, err := h.Query.ListRealmMachineAccounts(ctx, &pb.ListRealmMachineAccountsReq{})
		if err != nil {
			return nil, err
		}
		accounts = resp.GetAccounts()
	}
	out := make([]*pb.BotSummary, 0, len(accounts))
	for _, u := range accounts {
		// The kind is checked HERE for both sources: a membership is held by
		// people and machines alike.
		if u.GetKind() != pb.AccountKind_BOT {
			continue
		}
		bot := &pb.BotSummary{
			Id:       u.GetId(),
			Email:    u.GetEmail(),
			Disabled: u.GetDisabledAt() != nil,
		}
		if botSummaryFill != nil {
			if err := botSummaryFill(ctx, h, bot); err != nil {
				return nil, err
			}
		}
		out = append(out, bot)
	}
	return &pb.ListBotsResp{Bots: out}, nil
}

// botSummaryFill, set by bot_roles, adds what a feature knows about a bot to
// its directory entry (the roles it holds).
var botSummaryFill func(ctx context.Context, h *AuthServiceHandler, bot *pb.BotSummary) error

// ListBotRoles returns the roles a machine account may hold — API-realm only.
func (h *AuthServiceHandler) ListBotRoles(ctx context.Context, _ *pb.ListBotRolesReq) (_ *pb.ListBotRolesResp, err error) {
	defer markReplaySafe(&err)
	if _, err := callerUserID(ctx); err != nil {
		return nil, Unauthenticated(err)
	}
	resp, err := h.Query.ListApiRealmRoles(ctx, &pb.ListApiRealmRolesReq{})
	if err != nil {
		return nil, err
	}
	// The same ceiling CreateBot enforces, so what is offered is accepted.
	grantable, err := h.grantableRoleIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*pb.BotRole, 0, len(resp.GetRoles()))
	for _, r := range resp.GetRoles() {
		if !grantable[r.GetId()] {
			continue
		}
		out = append(out, &pb.BotRole{Id: r.GetId(), Name: r.GetName(), Description: r.GetDescription()})
	}
	return &pb.ListBotRolesResp{Roles: out}, nil
}

// operableBot is the machine account target an operator may act on: a bot of
// the caller's organization (where the realm has organizations), visible to
// them, and holding no role above their own ceiling. Every refusal but the
// ceiling is the one opaque "not a machine account" answer. IssueBotToken and
// the bot_token_guard endpoints share it.
func (h *AuthServiceHandler) operableBot(ctx context.Context, target string) (*pb.User, error) {
	// The target must be a bot IN THE CALLER'S ORGANIZATION, where the realm
	// has organizations. Both halves are load-bearing and the second was
	// missing: `user_id` arrives on the wire, so an operator in one company
	// could name a machine account in another and mint a working credential
	// for it. The listing that leaked those ids made that a two-step attack
	// with no barrier between the steps. A realm without organizations is one
	// organization, and every machine account in it is the operator's.
	orgs, err := botOrgScopeOrNil()
	if err != nil {
		return nil, err
	}
	if orgs != nil {
		var inOrg bool
		if orgID, named := ctx.Value(botOrgKey{}).(string); named {
			inOrg, err = orgs.isMemberOf(ctx, h, target, orgID)
		} else {
			inOrg, err = orgs.isMember(ctx, h, target)
		}
		if err != nil {
			return nil, err
		}
		if !inOrg {
			// One message for "not a bot", "not here", and "does not exist":
			// the caller must not learn which, or the refusal becomes a
			// directory of other companies' accounts.
			return nil, refusal(ctx, codes.PermissionDenied, errNotABotAccount.Error(), CodeNotABot, "", MsgNotABot, nil)
		}
	}

	// Read the target and refuse a person. Read FIRST: minting and then
	// checking would leave a live credential behind on the refusal path.
	userResp, err := h.Query.GetUserById(ctx, &pb.GetUserByIdReq{UserId: target})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			// Does not exist reads like "not a bot" — see above.
			return nil, refusal(ctx, codes.PermissionDenied, errNotABotAccount.Error(), CodeNotABot, "", MsgNotABot, nil)
		}
		return nil, err
	}
	if userResp.GetUser().GetKind() != pb.AccountKind_BOT {
		// The message names the RULE, not the account: a caller must not
		// learn from the refusal whether the id belongs to a person, a bot it
		// may not touch, or nothing at all.
		return nil, refusal(ctx, codes.PermissionDenied, errNotABotAccount.Error(), CodeNotABot, "", MsgNotABot, nil)
	}
	// Not above the minting operator. A token acts with the bot's roles, so
	// minting for a bot whose role the operator could not have GRANTED is
	// handing out what they themselves may not do — the rule CreateBot holds
	// at creation, held here too, because the bot may have been created by
	// someone with more. (The token's subset only narrows the bot; it cannot
	// lift this.)
	if err := h.checkMayActAsBot(ctx, target); err != nil {
		return nil, err
	}
	return userResp.GetUser(), nil
}

// errBotAboveCaller is the refusal for minting for a machine account that holds
// a role the operator could not grant. Named like the CreateBot refusal: the
// rule, not the bot's contents.
var errBotAboveCaller = errors.New("that machine account holds a role carrying permissions you do not hold — a token for it would act beyond your own")

// checkMayActAsBot refuses when the bot holds any role above the caller's
// ceiling (grantableRoleIDs, the one answer CreateBot also reads).
func (h *AuthServiceHandler) checkMayActAsBot(ctx context.Context, botID string) error {
	grants, err := h.Query.GetUserRoleGrants(ctx, &pb.GetUserRoleGrantsReq{UserId: botID})
	if err != nil {
		return err
	}
	grantable, err := h.grantableRoleIDs(ctx)
	if err != nil {
		return err
	}
	for _, g := range grants.GetGrants() {
		if !grantable[g.GetRoleId()] {
			return refusal(ctx, codes.PermissionDenied, errBotAboveCaller.Error(),
				CodeRoleAboveCaller, "user_id", MsgBotAboveCaller, nil)
		}
	}
	return nil
}

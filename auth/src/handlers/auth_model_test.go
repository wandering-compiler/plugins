package handlers

import (
	"context"
	"errors"
	"testing"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestParseAuthModel(t *testing.T) {
	m, err := ParseAuthModel("tenancy=multi;registration=closed;machine_accounts=mcp_only")
	if err != nil || m["registration"] != "closed" || m["machine_accounts"] != "mcp_only" || len(m) != 3 {
		t.Fatalf("ParseAuthModel = %v, %v", m, err)
	}
	if m, err := ParseAuthModel(""); m != nil || err != nil {
		t.Errorf("empty: %v, %v — want no model", m, err)
	}
	for _, bad := range []string{"registration", "registration=", "=closed", "a=b;a=c"} {
		if _, err := ParseAuthModel(bad); err == nil {
			t.Errorf("ParseAuthModel(%q) accepted a malformed value", bad)
		}
	}
}

// A closed or federated realm takes no registration from any caller: SignUp,
// ConfirmSignUp and an account through a provider are refused before
// anything is read, and all that is written is the attempt's history row (the
// handler has no other store here). Open and
// undeclared realms are not refused by the model.
func TestAuthModel_ClosedRealmTakesNoRegistration(t *testing.T) {
	// SignUp that issues a session: the parked registration signs nobody in
	// and has no history row.
	savedConfirm := signUpConfirmation
	signUpConfirmation = nil
	t.Cleanup(func() { signUpConfirmation = savedConfirm })
	ctx := context.Background()
	for _, reg := range []string{"closed", "federated"} {
		h := &AuthServiceHandler{AuthModel: AuthModel{"registration": reg}}
		log := keepHistory(h)
		if _, err := h.SignUp(ctx, &pb.SignUpReq{Email: "a@example.com", Password: "pw"}); !errors.Is(err, errSignUpClosed) {
			t.Errorf("%s: SignUp = %v, want the closed-registration refusal", reg, err)
		}
		if _, err := h.ConfirmSignUp(ctx, &pb.ConfirmSignUpReq{PendingId: "p", Code: "c"}); !errors.Is(err, errSignUpClosed) {
			t.Errorf("%s: ConfirmSignUp = %v", reg, err)
		}
		log.refused(t, reg, pb.SignInMethod_SIGN_IN_METHOD_SIGN_UP, pb.SignInMethod_SIGN_IN_METHOD_SIGN_UP_CONFIRM)
		if _, err := h.createOAuthAccount(ctx, "google", "sub", "a@example.com", true, "", ""); !errors.Is(err, errSignUpClosed) {
			t.Errorf("%s: an account through a provider = %v", reg, err)
		}
	}
	for _, m := range []AuthModel{nil, {"registration": "open"}, {"registration": "invite"}} {
		h := &AuthServiceHandler{AuthModel: m}
		if err := h.refuseRegistration(); err != nil {
			t.Errorf("%v: registration refused by the model: %v", m, err)
		}
	}
}

// An mcp_only realm mints no personal API token; another realm is not
// refused by the model.
func TestAuthModel_MCPOnlyMintsNoPersonalToken(t *testing.T) {
	h := &AuthServiceHandler{AuthModel: AuthModel{"machine_accounts": "mcp_only"}}
	log := keepHistory(h)
	_, err := h.CreateApiToken(sessionCallerCtx("u1", "sess-1"), &pb.CreateApiTokenReq{})
	if status.Code(err) != codes.PermissionDenied || !errors.Is(err, errNoPersonalTokens) {
		t.Fatalf("CreateApiToken in an mcp_only realm = %v, want PermissionDenied", err)
	}
	log.refused(t, "mcp_only", pb.SignInMethod_SIGN_IN_METHOD_API_TOKEN)
	for _, m := range []AuthModel{nil, {"machine_accounts": "api_tokens"}} {
		if err := (&AuthServiceHandler{AuthModel: m}).refusePersonalToken(); err != nil {
			t.Errorf("%v: CreateApiToken refused by the model: %v", m, err)
		}
	}
}

// A realm with no machine accounts mints no token and creates no bot.
func TestAuthModel_NoMachineAccounts(t *testing.T) {
	h := &AuthServiceHandler{AuthModel: AuthModel{"machine_accounts": "none"}}
	log := keepHistory(h)
	ctx := sessionCallerCtx("u1", "sess-1")
	if _, err := h.CreateApiToken(ctx, &pb.CreateApiTokenReq{}); !errors.Is(err, errNoPersonalTokens) {
		t.Errorf("CreateApiToken = %v", err)
	}
	if _, err := h.CreateBot(ctx, &pb.CreateBotReq{}); !errors.Is(err, errModelNoMachineAccounts) {
		t.Errorf("CreateBot = %v", err)
	}
	if _, err := h.IssueBotToken(ctx, &pb.IssueBotTokenReq{}); !errors.Is(err, errModelNoMachineAccounts) {
		t.Errorf("IssueBotToken = %v", err)
	}
	log.refused(t, "none", pb.SignInMethod_SIGN_IN_METHOD_API_TOKEN, pb.SignInMethod_SIGN_IN_METHOD_BOT_TOKEN)
	if err := (&AuthServiceHandler{AuthModel: AuthModel{"machine_accounts": "service_accounts"}}).refuseMachineAccounts(); err != nil {
		t.Errorf("service_accounts: bots refused by the model: %v", err)
	}
}

// refused asserts the history holds one row per method, in order, none of
// them a success: what the model refuses is an attempt like any other.
func (l *historyLog) refused(t *testing.T, what string, methods ...pb.SignInMethod) {
	t.Helper()
	if len(l.rows) != len(methods) {
		t.Fatalf("%s: %d history rows, want one per refused attempt (%d)", what, len(l.rows), len(methods))
	}
	for i, m := range methods {
		if r := l.rows[i]; r.GetMethod() != m || r.GetOutcome() == pb.SignInOutcome_SIGN_IN_OUTCOME_OK || r.GetOutcome() == pb.SignInOutcome_SIGN_IN_OUTCOME_UNSPECIFIED {
			t.Errorf("%s: row %d = %v / %v, want a refused %v", what, i, r.GetMethod(), r.GetOutcome(), m)
		}
	}
}

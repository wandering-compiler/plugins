package handlers

import (
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AuthModel is the activation's declared auth model: what the realm is, axis
// by axis (registration=closed, machine_accounts=mcp_only, …). Codegen
// generates it from the domain's `(w17.domain).plugins[].auth_model` into the
// `w17_auth_model` env and bakes it into the binary, so a host cannot set it.
// Empty: the domain declares no model, and nothing of one is enforced.
//
// Codegen already refuses a declared model the activation's features, roles
// and surfaces contradict, so a method a feature the axes rule out never
// exists here. What it cannot see is a call from the project's own code to a
// method that does exist; those are refused here
// (docs/decisions/a-domain-declares-its-auth-model.md, "What the plugin
// enforces at run time"):
//
//   - registration closed or federated: SignUp and ConfirmSignUp, and an
//     account created through an identity provider. An account an operator
//     creates (admin_accounts) is not registration and stays allowed.
//   - machine_accounts mcp_only or none: CreateApiToken. oauth_server stages
//     api_token for its own tokens, so the method exists, and the model says
//     nobody mints a personal one; the MCP clients' tokens do not go through it.
//   - machine_accounts none: CreateBot and IssueBotToken too.
//
// Settings stay honoured: a model does not replace one (invite_only=false for
// a bootstrap keeps working), and the storage layer's methods, the domain's
// trusted code, are not refused.
type AuthModel map[string]string

// ParseAuthModel reads the `w17_auth_model` value: `axis=value` pairs joined
// by `;`. Empty is no model. A malformed value refuses the boot: it is
// generated, so one that does not parse is a build that was tampered with or
// a codegen bug, and a realm must not start without the model it declared.
func ParseAuthModel(s string) (AuthModel, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	m := AuthModel{}
	for _, pair := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("w17_auth_model %q: want axis=value pairs joined by ';' (codegen generates it from the domain's auth_model)", s)
		}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("w17_auth_model %q: axis %s given twice", s, k)
		}
		m[k] = v
	}
	return m, nil
}

// registrationClosed: the realm takes no registration — closed, or federated
// (an identity provider links an existing account and never creates one).
func (m AuthModel) registrationClosed() bool {
	r := m["registration"]
	return r == "closed" || r == "federated"
}

// errNoPersonalTokens refuses CreateApiToken in a realm whose machine
// accounts are its MCP clients only, or that has none.
var errNoPersonalTokens = status.Error(codes.PermissionDenied,
	"this realm issues no personal API tokens (its auth model: machine_accounts mcp_only or none)")

// errModelNoMachineAccounts refuses a bot in a realm that has no machine accounts.
var errModelNoMachineAccounts = status.Error(codes.PermissionDenied,
	"this realm has no machine accounts (its auth model: machine_accounts none)")

// refuseRegistration: SignUp, ConfirmSignUp and an account created through an
// identity provider, in a realm whose model takes no registration. The answer
// is the one an address outside the allowlist gets.
func (h *AuthServiceHandler) refuseRegistration() error {
	if h.AuthModel.registrationClosed() {
		return errSignUpClosed
	}
	return nil
}

// refusePersonalToken: CreateApiToken in an mcp_only realm, or one with no
// machine accounts.
func (h *AuthServiceHandler) refusePersonalToken() error {
	if ma := h.AuthModel["machine_accounts"]; ma == "mcp_only" || ma == "none" {
		return errNoPersonalTokens
	}
	return nil
}

// refuseMachineAccounts: CreateBot and IssueBotToken in a realm with no
// machine accounts.
func (h *AuthServiceHandler) refuseMachineAccounts() error {
	if h.AuthModel["machine_accounts"] == "none" {
		return errModelNoMachineAccounts
	}
	return nil
}

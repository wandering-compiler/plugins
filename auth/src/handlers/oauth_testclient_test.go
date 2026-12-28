package handlers

import "net/http"

// The package's tests stand fake identity providers up on httptest servers,
// which listen on 127.0.0.1 — an address the provider client (the SDK's
// egress guard) refuses by default. So the test binary's provider client is
// the same guard with loopback allowed: what a deployment gets with
// oauth_provider_allow=loopback. TestOAuthHTTPClient_IsTheEgressGuard holds
// the default client to the refusal.
func init() {
	oauthHTTPClient = loopbackGuardedClient()
}

func loopbackGuardedClient() *http.Client {
	h := &AuthServiceHandler{OAuthRedirectBase: testRedirectBase, OAuthProviderAllow: "loopback"}
	if err := checkOAuthConfig(h); err != nil {
		panic(err)
	}
	return oauthHTTPClient
}

// testRedirectBase is the oauth_redirect_base a test handler that runs
// ValidateConfig carries: the test binary compiles every feature, oauth
// included, and an oauth activation boots only with one.
const testRedirectBase = "https://app.example"

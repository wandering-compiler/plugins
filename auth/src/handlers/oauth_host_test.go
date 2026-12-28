package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/metadata"
)

// The callback URL is built on the configured base only. The host the
// request claims — the gateway's x-w17-host stamp, an X-Forwarded-Host —
// never reaches it: a forged Host would otherwise name the host the provider
// sends the code to.
func TestOAuthRedirectURI_FromTheConfiguredBaseOnly(t *testing.T) {
	in := func(kv ...string) context.Context {
		return testWire(context.Background(), metadata.Pairs(kv...))
	}
	h := &AuthServiceHandler{OAuthRedirectBase: "https://id.example.com/"}
	for name, ctx := range map[string]context.Context{
		"gateway stamp":   in("x-w17-host", "evil.example"),
		"propagated Host": in("x-forwarded-host", "evil.example, proxy.internal"),
		"none":            context.Background(),
	} {
		got, err := h.oauthRedirectURI(ctx, "google")
		if err != nil || got != "https://id.example.com/auth/oauth/google/callback" {
			t.Errorf("%s: %q, %v; want the configured base's callback", name, got, err)
		}
	}
}

// The boot check reads the base trimmed; so does the URL built from it.
func TestOAuthRedirectURI_ABaseWithSpacesAround(t *testing.T) {
	h := &AuthServiceHandler{OAuthRedirectBase: " https://id.example.com/ "}
	if err := checkOAuthConfig(h); err != nil {
		t.Fatalf("the boot refuses it: %v", err)
	}
	if got, err := h.oauthRedirectURI(context.Background(), "google"); err != nil || got != "https://id.example.com/auth/oauth/google/callback" {
		t.Errorf("%q, %v", got, err)
	}
}

// A sign-in started on a configured origin comes back to it; the request's
// host chooses only by an exact match, and any other host gets the base.
func TestOAuthRedirectURI_AConfiguredOrigin(t *testing.T) {
	h := &AuthServiceHandler{OAuthRedirectBase: "https://app.example.com",
		OAuthCallbackOrigins: "https://acme.example.com/, https://Beta.example.com:443 http://localhost:16051"}
	for host, want := range map[string]string{
		"acme.example.com":           "https://acme.example.com",
		"ACME.example.com":           "https://acme.example.com",
		"beta.example.com":           "https://Beta.example.com:443",
		"localhost:16051":            "http://localhost:16051",
		"localhost":                  "https://app.example.com",
		"acme.example.com:8443":      "https://app.example.com",
		"evil.example":               "https://app.example.com",
		"acme.example.com.evil.test": "https://app.example.com",
		"x.acme.example.com":         "https://app.example.com",
	} {
		ctx := testWire(context.Background(), metadata.Pairs("x-w17-host", host, "x-w17-rest-prefix", "/api/v1"))
		if got, err := h.oauthRedirectURI(ctx, "dev"); err != nil || got != want+"/api/v1/auth/oauth/dev/callback" {
			t.Errorf("%s: %q, %v; want %s's callback", host, got, err, want)
		}
	}
	if got, err := h.oauthRedirectURI(context.Background(), "dev"); err != nil || got != "https://app.example.com/auth/oauth/dev/callback" {
		t.Errorf("no host: %q, %v; want the base's callback", got, err)
	}
}

// An entry that is not an exact origin, or a host named twice, stops the boot.
func TestCheckOAuthConfig_CallbackOrigins(t *testing.T) {
	for origins, ok := range map[string]bool{
		"": true,
		"https://acme.example.com,https://beta.example.com": true,
		"acme.example.com":                                      false,
		"https://*.example.com":                                 false,
		"https://user:pw@acme.example.com":                      false,
		"https://acme.example.com?x=1":                          false,
		"https://acme.example.com,https://ACME.example.com:443": false,
	} {
		err := checkOAuthConfig(&AuthServiceHandler{OAuthRedirectBase: "https://app.example.com", OAuthCallbackOrigins: origins})
		if (err == nil) != ok {
			t.Errorf("oauth_callback_origins %q: %v, want ok=%t", origins, err, ok)
		}
	}
}

// Without a base there is no callback URL: the request's host is not a
// fallback.
func TestOAuthRedirectURI_RefusesWithoutABase(t *testing.T) {
	h := &AuthServiceHandler{}
	ctx := testWire(context.Background(), metadata.Pairs("x-w17-host", "app.example.com"))
	if got, err := h.oauthRedirectURI(ctx, "google"); !errors.Is(err, errOAuthRedirectBaseMissing) {
		t.Fatalf("no base: %q, %v; want errOAuthRedirectBaseMissing", got, err)
	}
}

// The callback URL carries the REST surface's prefix the gateway stamps, so
// it is the route the gateway serves (/api/v1/auth/oauth/…/callback): never
// twice, and only a plain path.
func TestOAuthRedirectURI_CarriesTheSurfacePrefix(t *testing.T) {
	in := func(kv ...string) context.Context {
		return testWire(context.Background(), metadata.Pairs(kv...))
	}
	h := &AuthServiceHandler{OAuthRedirectBase: "https://app.example.com"}
	for name, c := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"prefix":           {in("x-w17-rest-prefix", "/api/v1"), "https://app.example.com/api/v1/auth/oauth/dev/callback"},
		"trailing slash":   {in("x-w17-rest-prefix", "/api/v1/"), "https://app.example.com/api/v1/auth/oauth/dev/callback"},
		"no prefix":        {context.Background(), "https://app.example.com/auth/oauth/dev/callback"},
		"not a plain path": {in("x-w17-rest-prefix", "//evil.example"), "https://app.example.com/auth/oauth/dev/callback"},
		"a query smuggled": {in("x-w17-rest-prefix", "/api?x=1"), "https://app.example.com/auth/oauth/dev/callback"},
		"a parent segment": {in("x-w17-rest-prefix", "/api/../x"), "https://app.example.com/auth/oauth/dev/callback"},
	} {
		if got, err := h.oauthRedirectURI(c.ctx, "dev"); err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, c.want)
		}
	}
	h.OAuthRedirectBase = "http://localhost:16051/api/v1/"
	if got, _ := h.oauthRedirectURI(in("x-w17-rest-prefix", "/api/v1"), "dev"); got != "http://localhost:16051/api/v1/auth/oauth/dev/callback" {
		t.Errorf("a base with the prefix already: %q", got)
	}
	if got, _ := h.oauthRedirectURI(context.Background(), "dev"); got != "http://localhost:16051/api/v1/auth/oauth/dev/callback" {
		t.Errorf("a base with the prefix, a gateway that sends none: %q", got)
	}
}

// An oauth activation boots only with an absolute http(s) base.
func TestCheckOAuthConfig_RequiresABase(t *testing.T) {
	saved := oauthHTTPClient
	defer func() { oauthHTTPClient = saved }()
	for base, ok := range map[string]bool{
		"":                               false,
		"   ":                            false,
		"app.example.com":                false,
		"/api/v1":                        false,
		"ftp://app.example.com":          false,
		"https://user:pw@app.example":    false,
		"https://app.example.com?x=1":    false,
		"https://app.example.com#frag":   false,
		"https://app.example.com":        true,
		"http://localhost:16051":         true,
		"https://app.example.com/api/v1": true,
	} {
		err := checkOAuthConfig(&AuthServiceHandler{OAuthRedirectBase: base})
		if (err == nil) != ok {
			t.Errorf("oauth_redirect_base %q: %v, want ok=%t", base, err, ok)
		}
		if base == "" && err != nil && !strings.Contains(err.Error(), "oauth_redirect_base is required") {
			t.Errorf("the refusal does not name the setting: %v", err)
		}
	}
}

// The provider client is the SDK's egress guard: a token URL on a loopback
// (or private, or metadata) address is refused at the dial unless
// oauth_provider_allow names its class; an unknown class refuses the boot.
func TestOAuthHTTPClient_IsTheEgressGuard(t *testing.T) {
	saved := oauthHTTPClient
	defer func() { oauthHTTPClient = saved }()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer idp.Close()

	oauthHTTPClient = mustGuardedClient()
	if resp, err := oauthHTTPClient.Get(idp.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("the default provider client reached a loopback address")
	}
	if err := checkOAuthConfig(&AuthServiceHandler{OAuthRedirectBase: "https://app.example.com", OAuthProviderAllow: "loopback"}); err != nil {
		t.Fatal(err)
	}
	resp, err := oauthHTTPClient.Get(idp.URL)
	if err != nil {
		t.Fatalf("loopback allowed, still refused: %v", err)
	}
	_ = resp.Body.Close()
	if err := checkOAuthConfig(&AuthServiceHandler{OAuthRedirectBase: "https://app.example.com", OAuthProviderAllow: "public"}); err == nil {
		t.Fatal("an unknown address class booted")
	}
}

// oauth_redirect_rest_prefix=false: the 0.2 URL, for a callback the project's
// own app serves (it completes the sign-in with OAuthComplete). Moving to 0.3
// changed every provider's redirect_uri with no way back.
func TestOAuthRedirectURI_WithoutThePrefixWhenTheAppServesTheCallback(t *testing.T) {
	in := func(kv ...string) context.Context {
		return testWire(context.Background(), metadata.Pairs(kv...))
	}
	h := &AuthServiceHandler{OAuthRedirectBase: "https://auth.example.com", OAuthRedirectWithoutPrefix: true}
	if got, err := h.oauthRedirectURI(in("x-w17-rest-prefix", "/api/v1"), "google"); err != nil || got != "https://auth.example.com/auth/oauth/google/callback" {
		t.Errorf("without the prefix: %q, %v", got, err)
	}
	h.OAuthRedirectWithoutPrefix = false
	if got, err := h.oauthRedirectURI(in("x-w17-rest-prefix", "/api/v1"), "google"); err != nil || got != "https://auth.example.com/api/v1/auth/oauth/google/callback" {
		t.Errorf("the default keeps the prefix: %q, %v", got, err)
	}
}

package handlers

import (
	"context"
	"testing"

	"google.golang.org/grpc/metadata"
)

// The callback URL is built on the host the browser used, as the gateway
// forwards it — never on gRPC's own :authority — unless a public base is
// configured, which wins.
func TestOAuthRedirectURI_FromTheForwardedHost(t *testing.T) {
	h := &AuthServiceHandler{}
	in := func(kv ...string) context.Context {
		return testWire(context.Background(), metadata.Pairs(kv...))
	}
	for name, c := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"gateway stamp":         {in("x-w17-host", "app.example.com", "x-forwarded-host", "other.example.com"), "https://app.example.com/auth/oauth/google/callback"},
		"propagated Host":       {in("x-forwarded-host", "Shop.Example.com:8443, proxy.internal"), "https://shop.example.com:8443/auth/oauth/google/callback"},
		"gRPC authority only":   {in("host", "app-storage:50051"), "/auth/oauth/google/callback"},
		"none":                  {context.Background(), "/auth/oauth/google/callback"},
		"a host bent into path": {in("x-w17-host", "evil.example/x?"), "/auth/oauth/google/callback"},
	} {
		if got := h.oauthRedirectURI(c.ctx, "google"); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	h.OAuthRedirectBase = "https://id.example.com/"
	if got := h.oauthRedirectURI(in("x-w17-host", "app.example.com"), "google"); got != "https://id.example.com/auth/oauth/google/callback" {
		t.Errorf("configured base: %q", got)
	}
}

// The callback URL carries the REST surface's prefix the gateway stamps, so
// it is the route the gateway serves (/api/v1/auth/oauth/…/callback): on the
// derived base and the configured one alike, never twice, and only a plain
// path.
func TestOAuthRedirectURI_CarriesTheSurfacePrefix(t *testing.T) {
	in := func(kv ...string) context.Context {
		return testWire(context.Background(), metadata.Pairs(kv...))
	}
	h := &AuthServiceHandler{}
	for name, c := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"derived host":     {in("x-w17-host", "localhost:16051", "x-w17-rest-prefix", "/api/v1"), "https://localhost:16051/api/v1/auth/oauth/dev/callback"},
		"trailing slash":   {in("x-w17-host", "app.example.com", "x-w17-rest-prefix", "/api/v1/"), "https://app.example.com/api/v1/auth/oauth/dev/callback"},
		"no prefix":        {in("x-w17-host", "app.example.com"), "https://app.example.com/auth/oauth/dev/callback"},
		"not a plain path": {in("x-w17-host", "app.example.com", "x-w17-rest-prefix", "//evil.example"), "https://app.example.com/auth/oauth/dev/callback"},
		"a query smuggled": {in("x-w17-host", "app.example.com", "x-w17-rest-prefix", "/api?x=1"), "https://app.example.com/auth/oauth/dev/callback"},
		"a parent segment": {in("x-w17-host", "app.example.com", "x-w17-rest-prefix", "/api/../x"), "https://app.example.com/auth/oauth/dev/callback"},
	} {
		if got := h.oauthRedirectURI(c.ctx, "dev"); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	h.OAuthRedirectBase = "http://localhost:16051"
	if got := h.oauthRedirectURI(in("x-w17-rest-prefix", "/api/v1"), "dev"); got != "http://localhost:16051/api/v1/auth/oauth/dev/callback" {
		t.Errorf("configured base: %q", got)
	}
	h.OAuthRedirectBase = "http://localhost:16051/api/v1/"
	if got := h.oauthRedirectURI(in("x-w17-rest-prefix", "/api/v1"), "dev"); got != "http://localhost:16051/api/v1/auth/oauth/dev/callback" {
		t.Errorf("a base with the prefix already: %q", got)
	}
	if got := h.oauthRedirectURI(context.Background(), "dev"); got != "http://localhost:16051/api/v1/auth/oauth/dev/callback" {
		t.Errorf("a base with the prefix, a gateway that sends none: %q", got)
	}
}

// oauth_redirect_rest_prefix=false: the 0.2 URL, for a callback the project's
// own app serves (it completes the sign-in with OAuthComplete). Moving to 0.3
// changed every provider's redirect_uri with no way back (01a2bbd8).
func TestOAuthRedirectURI_WithoutThePrefixWhenTheAppServesTheCallback(t *testing.T) {
	in := func(kv ...string) context.Context {
		return testWire(context.Background(), metadata.Pairs(kv...))
	}
	h := &AuthServiceHandler{OAuthRedirectBase: "https://auth.example.com", OAuthRedirectWithoutPrefix: true}
	if got := h.oauthRedirectURI(in("x-w17-rest-prefix", "/api/v1"), "google"); got != "https://auth.example.com/auth/oauth/google/callback" {
		t.Errorf("without the prefix: %q", got)
	}
	h.OAuthRedirectWithoutPrefix = false
	if got := h.oauthRedirectURI(in("x-w17-rest-prefix", "/api/v1"), "google"); got != "https://auth.example.com/api/v1/auth/oauth/google/callback" {
		t.Errorf("the default keeps the prefix: %q", got)
	}
}

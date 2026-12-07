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
		return metadata.NewIncomingContext(context.Background(), metadata.Pairs(kv...))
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

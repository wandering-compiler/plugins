package handlers

import (
	"context"
	"testing"

	"google.golang.org/grpc/metadata"
)

// The authenticator app shows an entry under its issuer. With totp_issuer
// empty the issuer is the host the enrolment arrived on, without a port, so
// an entry never shows the account's address alone.
func TestTotpIssuer(t *testing.T) {
	in := func(kv ...string) context.Context {
		return testWire(context.Background(), metadata.Pairs(kv...))
	}
	for name, tc := range map[string]struct {
		configured string
		ctx        context.Context
		want       string
	}{
		"configured wins":   {"Acme", in("x-w17-host", "app.example.com"), "Acme"},
		"the request host":  {"", in("x-w17-host", "app.example.com"), "app.example.com"},
		"without its port":  {"", in("x-w17-host", "app.example.com:8443"), "app.example.com"},
		"an IPv6 host":      {"", in("x-w17-host", "[::1]:8080"), "::1"},
		"no host, no label": {"", context.Background(), ""},
	} {
		h := &AuthServiceHandler{TotpIssuer: tc.configured}
		if got := h.totpIssuer(tc.ctx); got != tc.want {
			t.Errorf("%s: totpIssuer = %q, want %q", name, got, tc.want)
		}
	}
}

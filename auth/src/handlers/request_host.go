package handlers

import (
	"context"
	"strings"

	"github.com/wandering-compiler/sdk/go/lib/reqmeta"
)

// Shared by features: OAuth's callback URL and an authenticator's issuer
// are both built on the host the request arrived on, so these live in a
// file no feature gates.

// hostFromMeta is the host the request arrived on, as the gateway forwards
// it: x-w17-host first (the gateway's own stamp — the Host header, or
// X-Forwarded-Host from a trusted proxy; the edge strips a client's copy),
// else x-forwarded-host (a REST surface that propagates Host forwards it
// under that name: gRPC owns `host`, the backend's own address, which is why
// reading `host` never saw the browser's). Only a plain host[:port] is
// taken; anything else is no host. Empty when absent.
func hostFromMeta(ctx context.Context) string {
	in := reqmeta.From(ctx)
	for _, v := range []string{in.Host(), firstOf(in.Header("x-forwarded-host"))} {
		if v == "" {
			continue
		}
		// X-Forwarded-Host may list every hop: the first is the client's.
		h := strings.ToLower(strings.TrimSpace(strings.Split(v, ",")[0]))
		if validHost(h) {
			return h
		}
	}
	return ""
}

// validHost reports whether h is a host name or address with an optional
// port, and nothing else a URL could be bent with.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, c := range h {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}

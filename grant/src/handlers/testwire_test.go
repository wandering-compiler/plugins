package handlers

import (
	"context"

	"google.golang.org/grpc/metadata"

	"github.com/wandering-compiler/sdk/go/lib/reqmeta/authority"
)

type testWireKey struct{}

// testWire is ctx served the way a trusted tier serves a call carrying md
// (authority.FromWire: the SDK keeps request metadata typed in-process and
// never reads grpc-go's incoming metadata), with md kept beside it for a
// test helper that adds a value to what a context already carries.
func testWire(ctx context.Context, md metadata.MD) context.Context {
	return authority.FromWire(context.WithValue(ctx, testWireKey{}, md), md)
}

// testWireMD is the metadata testWire served ctx with (nil when none).
func testWireMD(ctx context.Context) metadata.MD {
	md, _ := ctx.Value(testWireKey{}).(metadata.MD)
	return md
}

package relayserver

import (
	"google.golang.org/grpc"

	"github.com/wandering-compiler/sdk/go/lib/grpcclient"
)

// sdkDialOpts are the SDK's client serializer (grpcclient.ExternalDialOptions)
// every production cluster dial carries (tunnel.ClientOptions): since phase C
// the values a caller sets on a call (the ban set, the ticket, the owner)
// reach the wire only through it.
func sdkDialOpts() []grpc.DialOption { return grpcclient.ExternalDialOptions() }

// testDialOpts is opts after the SDK's client serializer.
func testDialOpts(opts ...grpc.DialOption) []grpc.DialOption {
	return append(sdkDialOpts(), opts...)
}

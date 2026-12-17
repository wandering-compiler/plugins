### Typed request metadata

The plugin reads and writes request metadata through the SDK's typed
interface (`lib/reqmeta`) instead of grpc-go's metadata API. It needs the
w17 0.3 SDK and codegen.

A refusal's operator copy (the gRPC status message) is prefixed with the
method the call serves, read from the call (`grpcerr.User`), instead of a
name the handler spelled out (`PaymentService`).

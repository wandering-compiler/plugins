### Typed request metadata

The plugin reads and writes request metadata through the SDK's typed
interface (`lib/reqmeta`) instead of grpc-go's metadata API. It needs the
w17 0.3 SDK and codegen.

The relay's servers parse request metadata as a trusted w17 tier does, and
its clients send through the SDK's serializer.

A refusal's operator copy (the gRPC status message) is prefixed with the
method the call serves, read from the call (`grpcerr.User`), instead of a
name the handler spelled out.

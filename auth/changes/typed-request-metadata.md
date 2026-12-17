### Typed request metadata, no OpenTelemetry

The plugin reads and writes request metadata through the SDK's typed
interface (`lib/reqmeta`) instead of grpc-go's metadata API, and reports
through `core/observx/obscore`, so it links no OpenTelemetry into the
binary it is composed into. It needs the w17 0.3 SDK and codegen.

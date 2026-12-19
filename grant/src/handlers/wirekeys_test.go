package handlers

// callerMetadataKey is where a gateway stamps the caller's envelope; handler
// code reads it through the SDK (principal.EnvelopeBytes), the tests stamp it.
const callerMetadataKey = "x-w17-user"

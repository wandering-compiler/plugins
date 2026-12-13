package handlers

// callerMetadataKey is the key a gateway stamps the verified principal's
// envelope under, spelled for the tests, which build the metadata a gateway
// would. The handlers read it through principal.EnvelopeBytes: the key name
// is a wire detail of the SDK.
const callerMetadataKey = "x-w17-user"

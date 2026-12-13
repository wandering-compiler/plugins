package handlers

// The wire keys a gateway stamps, spelled for the tests, which build the
// metadata and the AuthReq headers a gateway would. The handlers never name
// them: they read the request through lib/principal, whose key names are a
// wire detail of the SDK. A test that keys on one of these pins what today's
// gateway writes, not an API.
const (
	dpopJKTKey            = "x-w17-dpop-jkt"
	deviceKey             = "x-w17-device"
	surfaceKey            = "x-w17-surface"
	surfaceMCP            = "mcp"
	mcpResourceKey        = "x-w17-mcp-resource"
	scopeUserIDKey        = "x-w17-scope-user_id"
	userMetadataKey       = "x-w17-user"
	membershipKindsHeader = "x-w17-membership-kinds"
	audienceHeader        = "x-w17-audience"
	clientAddrKey         = "x-w17-client-addr"
	methodKey             = "x-w17-method"
	productHeader         = "x-w17-product"
	callerDomainKey       = "x-w17-caller-domain"
	orgFromHeader         = "x-w17-org-from"
	hostHeader            = "x-w17-host"
)

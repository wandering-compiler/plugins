package handlers

// The metadata keys a gateway stamps that handler code reads only through the
// SDK (principal, reqmeta): the tests build that metadata by hand.
const (
	scopeUserIDKey  = "x-w17-scope-user_id"
	userMetadataKey = "x-w17-user"
	// callerDomainKey is the calling domain the identity's private gateway
	// admitted; product_roles reads it through reqmeta.
	callerDomainKey = "x-w17-caller-domain"
)

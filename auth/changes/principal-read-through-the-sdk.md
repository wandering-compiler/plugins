### Reads the request through lib/principal only

The plugin no longer names the gateway's metadata keys (`x-w17-*`): it reads
the request context through `sdk/go/lib/principal` (`ProofThumbprint`, `Host`,
`OrgFrom`, `MembershipKinds`, `CallerDomain`, and `AuthHeaders` on
Authenticate), whose key names are a wire detail of the SDK. Behaviour is
unchanged. The device thumbprint of a request with a bound token is read from
its device id, where a 0.3 gateway no longer repeats it as `x-w17-dpop-jkt`,
so a password change keeps its per-device guess budget. Needs the SDK release
that carries these readers (0.3).

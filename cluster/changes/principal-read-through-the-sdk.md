### Reads the caller through lib/principal only

The plugin no longer names the gateway's envelope key (`x-w17-user`): it reads
the caller with `principal.EnvelopeBytes` from `sdk/go/lib/principal`, whose
key names are a wire detail of the SDK. Needs the SDK release that carries the
reader (0.3).

One case changes, and it closes a hole: a request carrying an empty envelope
value is now refused (`UNAUTHENTICATED`) like any other unreadable one. It
used to be taken for the project's own call, so it was bound to the internal
holder that every such request shared. The generated MCP, rpc and CLI auth
paths can stamp an empty envelope when the auth method answers an all-default
`AuthResp`. The project's own calls carry no envelope at all, so none of them
is newly refused.

Refusals are built with `grpcerr.User`. Their operator copy now names the
method being served, read from the call's context (`ClusterService.BanWorkers:
…`), instead of a name written into each call.

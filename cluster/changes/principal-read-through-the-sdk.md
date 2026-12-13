### Reads the caller through lib/principal only

The plugin no longer names the gateway's envelope key (`x-w17-user`): it reads
the caller with `principal.EnvelopeBytes` from `sdk/go/lib/principal`, whose
key names are a wire detail of the SDK. One case changes: a request carrying
an empty envelope value is refused like any other unreadable one, instead of
being taken for the project's own call (no gateway writes one). Needs the SDK
release that carries the reader (0.3).

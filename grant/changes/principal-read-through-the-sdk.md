### Reads the caller through lib/principal only

The plugin no longer names the gateway's envelope key (`x-w17-user`): it reads
the caller with `principal.EnvelopeBytes` from `sdk/go/lib/principal`, whose
key names are a wire detail of the SDK. Behaviour is unchanged. Needs the SDK
release that carries the reader (0.3).

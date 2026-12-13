### Reads the caller through lib/principal only

The plugin no longer names the gateway's envelope key (`x-w17-user`): it reads
the caller with `principal.EnvelopeBytes` from `sdk/go/lib/principal`, whose
key names are a wire detail of the SDK. Behaviour is unchanged. Needs the SDK
release that carries the reader (0.3).

The README's "Who a request acts for" now drops the caller with
`principal.Without(ctx)` instead of deleting the metadata key by hand.

Refusals are built with `grpcerr.User` instead of the deprecated
`grpcerr.ForUser` / `ForUserWith` (removed in 0.4). The person's sentence and
the error code are unchanged. The operator copy now names the method being
served, read from the call's context (`PaymentService.CreateCustomer: …`),
instead of a name written into each call.

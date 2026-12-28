### Requires the SDK from v0.3.3 again

0.3.1 required SDK v0.3.5, a release that changed only the TypeScript SDK, so
a project still pinned to v0.3.4 was refused this plugin ("sdk/go pin predates
this client"). The plugin requires v0.3.3, the oldest SDK whose Go module is
the one it is built against.

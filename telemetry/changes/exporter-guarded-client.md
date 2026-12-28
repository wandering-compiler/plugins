### The exporter follows no redirect

A redirect would have carried the export's headers (a backend's API key) to
wherever it pointed. The client is now the SDK's `egress.GuardedHTTPClient`,
allowed to dial private, loopback and link-local addresses (a collector beside
the deployment); `HTTP_PROXY` / `HTTPS_PROXY` are not read, as in every other
w17 egress client.

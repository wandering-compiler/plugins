### The Brevo client follows no redirect and dials no internal address

A redirect would have carried the `api-key` header to wherever it pointed.
The client is now the SDK's `egress.GuardedHTTPClient`: a redirect is an
error, a private or loopback address is refused (unless `brevo_base_url` is
plain http, a stub's), and `HTTP_PROXY` / `HTTPS_PROXY` are not read, as in
every other w17 egress client.

### The Stripe client follows no redirect and dials no internal address

The default client is now the SDK's `egress.GuardedHTTPClient`: a redirect is
an error, a private or loopback address is refused (unless the API base is
plain http, a stripe-mock's), and `HTTP_PROXY` / `HTTPS_PROXY` are not read,
as in every other w17 egress client.

### OAuth: the callback URL comes from configuration only; provider calls go through the egress guard (read first)

**`oauth_redirect_base` is required with the `oauth` feature.** The callback
URL (`redirect_uri`) used to be built from the request's `Host` when the
setting was empty. The `Host` is whatever the caller writes, so the only thing
between a forged one and a code delivered to the attacker's host was each
provider's exact match against its registered redirect URIs — a match some
providers loosen. The boot now refuses an oauth activation without the
setting, or with one that is not an absolute http(s) origin, and the handler
never reads the request's host for it. A deployment that relied on the
derived URL sets the variable to its public origin (a development stack:
`http://localhost:<port>`) and keeps the callback it registered. 

**A deployment on several organization hosts lists them in the new
`oauth_callback_origins`** (`https://acme.example.com,https://beta.example.com`).
A sign-in started on a listed origin comes back to it, as it did before; the
request's host only chooses among the configured origins, by an exact match.
Without the list every sign-in comes back to the base, where a page that
started on another host does not find its PKCE verifier.

**The token exchange and the userinfo fetch go through the SDK's egress
guard** (`egress.GuardedHTTPClient`). Their URLs are a row an administrator
edits, so they are data: a dial to a loopback, private, link-local (the cloud
metadata address), CGNAT, unspecified or multicast address is refused —
checked on the address actually dialled, after DNS — no redirect is followed,
and no proxy is taken from the environment. A provider on the deployment's own
network (a Keycloak beside the app), or a development stack's fake provider in
a container, is allowed by naming its address class in the new
`oauth_provider_allow` (`private`, `loopback`, `link_local`; comma-separated;
empty = public addresses only). An unknown class refuses the boot.

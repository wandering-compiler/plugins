### The OAuth callback URL is built on the host the browser used

Without `oauth_redirect_base`, the callback URL an identity provider returns
to was meant to be built on the request's host, but the plugin read a
metadata key the gateway never sends, so it was always the relative
`/auth/oauth/<provider>/callback`. A provider that requires an absolute,
registered redirect URI refused it, and a project on several hosts could not
have a callback per host. The plugin now reads the host the gateway forwards
(`x-w17-host`, else `x-forwarded-host`), and takes only a plain
`host[:port]`. A configured `oauth_redirect_base` still wins.

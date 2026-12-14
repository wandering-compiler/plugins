### The OAuth callback URL carries the REST surface's prefix

On a REST surface with a prefix (`/api/v1`), the callback URL sent to an
identity provider lacked it: `<base>/auth/oauth/<provider>/callback`, while
the gateway serves the callback at `<base>/api/v1/auth/oauth/…`. The provider
returned the browser to a 404 and the sign-in could not finish. A 0.3 gateway
now tells the plugin its prefix (`x-w17-rest-prefix`) and the callback URL
carries it, on a configured `oauth_redirect_base` and a derived one alike.
Register the new URL with your providers. Below 0.3, write the prefix into
`oauth_redirect_base`; it is not added twice.

The app and the gateway are expected on one origin: the callback returns the
browser to the site-relative `redirect_after` on its own origin. An app on
another origin puts the gateway behind its own (a reverse proxy of the API
prefix).

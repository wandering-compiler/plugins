### Keep the 0.2 OAuth callback: `oauth_redirect_rest_prefix`

From 0.3 the `redirect_uri` a sign-in through an identity provider sends
carries the REST surface's prefix the gateway serves (`/api/v1`), so it changed
on the move from 0.2: every provider refused the new URL until it was
registered, and a callback served by the project's own app (a route that
completes the sign-in with `OAuthComplete`) was no longer the one the browser
came back to. `oauth_redirect_rest_prefix=false` sends the 0.2 URL,
`<base>/auth/oauth/<provider>/callback`. The default keeps the prefix; either
way, register exactly the URL the plugin sends with every provider.

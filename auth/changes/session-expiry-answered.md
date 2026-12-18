### Every mint answers its session's expiry

`SignIn`, `SignUp`, `ConfirmSignUp`, `VerifyMfa` and `OAuthExchange` answer
`expires_at`: the expiry of the session they issued — `session_token_ttl_seconds`,
or `public_session_ttl_seconds` for a public computer — exactly the value
stored on the session. It is unset on a response that issues no session (a
challenge, a parked registration). A 0.3 gateway's web-session cookie takes its
`Max-Age` from it, so `session_token_ttl_seconds` is the one lifetime of a
browser session; the gateway's `<PREFIX>_WEB_SESSION_MAX_AGE_SECONDS` is
retired and refuses the boot while set. Needs the w17 codegen that reads
`expires_at` on a web-session mint.

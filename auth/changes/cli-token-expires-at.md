### `CliToken` answers when the session it issued ends

`CliTokenResp.expires_at` is the minted session's end (the approving
session's, capped by `session_token_ttl_seconds`), as the other mints answer
it. A project facade that redeems a code for a browser copies it into its own
response, which codegen 0.3 requires of every mint a web session keeps in its
cookie; until now there was no value to copy.

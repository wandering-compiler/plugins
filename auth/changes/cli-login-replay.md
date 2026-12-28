### `cli_login`: a replayed code ends its session

A `CliToken` code presented again after it was redeemed ends the session it
minted (`revoke_reason` CODE_REPLAYED), as the OAuth server's codes already
do; a replay racing the exchange leaves nothing minted. The session also
inherits "this is a public computer" from the one that approved it, and
`CliTokenResp.public_computer` says so. `cli_loopback_redirects = false`
refuses loopback redirects, for a deployment whose clients are all web apps.
New columns on `CliAuthCode`; generate and apply the migration.

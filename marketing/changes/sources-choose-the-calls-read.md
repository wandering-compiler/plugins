### `sources` chooses which calls reach Brevo

On a project generated with w17 0.3, where every node records the calls it
serves as system events, the new `sources` setting chooses the calls the
plugin reads: origins (`rest`, `mcp`, `admin`, `rpc`, `cli`, `storage`,
`business`) and chains of them, the edge first (`rest+storage`: the REST
calls and the storage calls a REST call made). Left empty, nothing changes:
the gateway's marketing calls of every surface, as before. A storage or
business call a chain names becomes a Brevo event when a signed-in user made
the request, never a contact attribute; with `sources` set, `include` and
`exclude` may name those methods, and `send` counts a call of a Query service
as reading. Projects generated with w17 0.2 and older read the gateway's
marketing calls whatever `sources` says.

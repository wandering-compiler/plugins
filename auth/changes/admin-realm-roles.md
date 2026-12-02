### The admin gives and takes a realm-wide role of an existing account

A new feature, `admin_realm_roles` (off by default; requires
`admin_accounts`): "Give role" and "Take role" on the Users page's detail,
`AuthService.AssignRealmRole` and `RevokeRealmRole`. Both take the picked
accounts (`ids`) and the role's name, act under `admin_accounts`' gate (the
endpoint ACL, a signed-in person, realm-wide) and hold the role to the
operator's ceiling, giving and taking alike.

Only a session-realm role held realm-wide: a role held in an organization
(`REALM_ROLE_ORG_HELD`) and an API-realm role (`REALM_ROLE_FOR_MACHINES`) are
refused, and so are an erased and a machine account (`REALM_ROLE_ACCOUNT`).
The role picker offers every role of the Roles page; the method decides.
Taking a wildcard role from the last active accounts that hold one is refused
(`LAST_ADMIN`), as Disable is. The grant emits `UserRoleAssigned`; the
revocation records the operator and emits `UserRoleRevoked`.

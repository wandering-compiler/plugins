### The backoffice adds an existing account to an organization

A new feature, `backoffice_members` (off by default; requires
`org_membership`): `AuthService.AddOrgMemberAdmin` makes an account a member
of the organization the request names by its slug, with the role granted
there — no invitation, no link. It acts realm-wide and only under the
endpoint ACL, holds the role to the operator's ceiling under the
organization's lock as `InviteToOrgAdmin` does, and emits
`OrgMembershipAdded` and `UserRoleAssigned`. A disabled, erased or machine
account, an unknown one and one already a member are refused
(`MEMBER_ACCOUNT_DISABLED`, `MEMBER_ACCOUNT_MACHINE`,
`MEMBER_ACCOUNT_UNKNOWN`, `ALREADY_MEMBER`).

The OrgMemberships page gets an "Add member" action (organization, account,
role). Exclude the method from a default role that grants `AuthService.*` to
every account, as you do the backoffice's invitation methods.

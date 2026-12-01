### The backoffice gives a role held in an organization only in one, and acts on rows by id

`AssignProductRole` gave a role held in an organization (`org_scoped`) when
the request named no organization. The grant was then held realm-wide: it
counted in every organization, and no organization's plan bounded it. One
empty organization field on the backoffice's grant page was enough. It is
refused now with `PRODUCT_ROLE_ORG_HELD` (400). A grant like that written
before still counts until it is revoked, and `RevokeProductRole` still ends
it — list the realm-wide grants (`ListProductRoleGrants` without `org_id`)
to find them.

An admin row action sends the picked rows' ids, a key `RevokeProductRole`
and `RetireProductRole` do not take. A project had to wrap them, and the
plugin refused the wrapper's call because the method was not in the ACL
lock. Two methods take the ids and are bound straight to the page, as
`DisallowOrgProducts` is for plan lines:

- `RevokeProductRoles` ends the grants picked by their row ids
  (`ProductRoleGrantInfo.id`).
- `RetireProductRoles` retires the backoffice's own roles picked by their
  ids. `ProductRoleInfo` carries the `id` now; it is empty for a preset.

Both are realm-wide only and gated by the endpoint ACL, like the methods
they stand beside.

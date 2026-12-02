### The backoffice creates an organization

A new feature, `backoffice_organizations` (off by default; requires
`org_membership`): a "Create organization" action on the Organizations page
and `AuthService.CreateOrganizationAdmin` (slug, name, kind). It writes the
organization through `AuthMutation.CreateOrganization`, so
`OrganizationCreated` reaches its subscribers as for any other, and makes
nobody a member. A slug that is not lowercase letters, digits and single
hyphens is refused (`ORGANIZATION_SLUG_INVALID`), and so is one a live
organization holds (`ORGANIZATION_SLUG_TAKEN`, AlreadyExists). Realm-wide and
only under the endpoint ACL.

It is an action rather than the page's `create`: a page slot cannot be gated
by a feature, and a `create` would add a route, a permission and a generated
test to every project with `org_membership`.

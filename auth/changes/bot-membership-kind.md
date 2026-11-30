### A machine account's membership has a kind (membership_kinds)

With `service_account`, `org_membership` and `membership_kinds` on, the
membership `CreateBot` adds now has a kind. Until now it had none, so an
audience that admits only some kinds refused every request the bot made,
the surface it was created on included.

- `CreateBotReq.kind` names it, held to what the operator may hand out, as
  an invitation's kind is.
- Without it, the bot joins with the operator's own kind in the
  organization: an operator on the staff surface creates a bot that works on
  the staff surface. An operator from outside the organization (a backoffice
  admin) passes on none.
- Where no audience admits by kind, nothing changes.

A bot created before this release keeps its empty kind; set it with
`UpdateOrgMembershipKind`.

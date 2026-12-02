### The backoffice invites an existing account

`InviteToOrgAdmin` takes `user_id` in place of `email` (exactly one of
them): the invitation is bound to that account's current address. A
disabled or erased account and a machine account are refused
(`INVITE_ACCOUNT_DISABLED`, `INVITE_ACCOUNT_MACHINE`), and so is an unknown
one (`INVITE_ACCOUNT_UNKNOWN`) and a request naming both
(`INVITE_EMAIL_OR_ACCOUNT`). `InviteToOrg`, the members' method, refuses
`user_id`: inviting an account is the backoffice's.

The OrgInvites page's "Invite to an organization" action has the field, with
an account picker over the Users page where there is one (`user_admin`). A
project with its own OrgInvites page adds `user_id` to the action's `fields`
to offer it.

With `invite_accept_from_list`, setting `backoffice_invite_hide_account_link`
to `true` answers no link for an invitation bound to an account: the person
accepts it from their own list, and the admin shows no link the operator
would only have to keep to themselves. An invitation to an address still
answers its link.

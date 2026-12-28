### Another organization's membership or machine account is NOT_FOUND

Naming a membership or a machine account of another organization is answered
exactly as an id that names nothing: `NOT_FOUND`, with the generic not-found
code and sentence, naming neither the row nor its organization. Another
company's ids are no oracle any more.

- `UpdateOrgMembershipRole`, `RemoveOrgMembership` and
  `UpdateOrgMembershipKind` answered `PERMISSION_DENIED` / `MEMBERSHIP_IN_ANOTHER_ORG` ("This
  membership belongs to another organization."), with both organizations'
  ids in the status message. The code and its catalogue sentence are gone.
- `IssueBotToken`, `SetBotRoles`, the bot_token_guard endpoints and the
  backoffice's `IssueServiceAccountToken` answered a person, another
  organization's machine account and a missing account with
  `PERMISSION_DENIED` / `NOT_A_MACHINE_ACCOUNT` ("Tokens can be issued only
  for the machine accounts of your organization."). All three are now that
  one `NOT_FOUND`; the code and its sentence are gone.

A client branching on `MEMBERSHIP_IN_ANOTHER_ORG` or `NOT_A_MACHINE_ACCOUNT`
branches on `NOT_FOUND` instead. A machine account above the operator's own
roles is still `PERMISSION_DENIED`: it is in the operator's organization.

# grant plugin — specification

What an organization shows before a person trusts it, approved by the
platform: its **envelope** — name, logos, verified host, links, colour,
language, operator — on the OAuth consent page, an invitation and sign-in on a
co-brand host. The organization proposes, the backoffice approves or rejects,
and only an approved envelope is ever read — a self-declared one would lend
another organization's name and logo to whoever typed them.

The hosts an organization is presented on are the auth plugin's `org_hosts`
feature: a host decides the organization a request acts in, which
Authenticate enforces, so the binding lives where it is enforced. A page on a
co-brand host asks the auth plugin which organization the host serves
(`GET /auth/hosts/{host}`) and then reads its envelope here.

The packages an organization is given (what its members can hold) are the
auth plugin's `org_packages` feature, which enforces them on every request.

## Surface

| method | who | REST |
|---|---|---|
| `ProposeEnvelope`, `GetMyEnvelopes` | a member, acting in the organization | `POST` / `GET /grant/orgs/{org}/envelopes` |
| `ListEnvelopeProposals`, `ApproveEnvelope`, `RejectEnvelope` | the backoffice, realm-wide | `GET /grant/admin/envelopes`, `POST …/{id}/approve`, `POST …/{id}/reject` |
| `GetOrgEnvelope` | anyone (unauthenticated, not limited per address: `public_limit: none`) | `GET /grant/envelopes/orgs/{org_id}` |

Which members and which operators may call a method is the project's endpoint
ACL.

`GetOrgEnvelope` is also offered to other domains' services (`presets.rpc`):
a domain whose `(w17.private_api)` confirms it serves it on its private
surface, over mutual TLS, to the domains it admits — a product's sign-in on a
co-brand host reads whose it is there, never from this domain's tiers.

| id | invariant | category | proof |
|---|---|---|---|
| grant/approved-only | Only an APPROVED envelope MUST be readable publicly; a proposal or a rejected one never is. | Security | `TestEnvelopeLifecycle` |
| grant/realm-decides | Approving and rejecting MUST be refused to a request acting inside an organization, unless its credential holds the method realm-wide (the auth plugin's `realm_permissions` scope: `*`, or the method's permission id): the backoffice may also be a member of an organization. | Security | `TestEnvelopeLifecycle`, `TestEnvelopeDecisions_TheBackofficeFromInsideAnOrganization`; live: `examples/grant-proof` |
| grant/one-approved | Approving a version MUST supersede the organization's previous approved one in the same transaction, and a unique index on `(org_id, approved_slot)` MUST keep two racing approvals from both committing (the loser is `Aborted`), on every dialect; nothing is deleted. | Data | `TestEnvelopeLifecycle`, `TestApproveEnvelopeRace` (the loser answered in the shape storage emits — `InvalidArgument` with `ErrorDetail{code: UNIQUE_VIOLATION}` — and as `AlreadyExists`; any other `InvalidArgument` passes through), the `Envelope` index |
| grant/lifecycle | `Envelope.status` MUST change only through the transitions its state machine declares (`(w17.state)`, `proto/types/models.proto`), enforced by the generated storage handler for every caller: an insert writes `proposed`; `approve` and `reject` start from `proposed` only, `supersede` from `approved` only (inside `ApproveEnvelopeRow`); `rejected` and `superseded` are final; no envelope is deleted. A decision of an envelope that is not `proposed` MUST be refused with `FailedPrecondition` / `TRANSITION_NOT_ALLOWED` and change nothing; an id that names no envelope MUST be `NotFound`. `decided_by` MUST be the caller of the decision, written by storage (the transitions' actor stamp): no request field names it. | Security | `TestEnvelopeDecisions_FollowTheStateMachine` (unit (mock): storage's answers as the contract defines them), `TestEnvelopeStatementsUseTheContractValues` (the declaration and the statements); the guard itself is generated and proved by the platform's contract tests |
| grant/decision-answered | `ApproveEnvelope` and `RejectEnvelope` MUST answer the version they decided whole — id, organization, status, fields, `proposed_at`, `decided_at`, decision note — as the decision's own statement returned it (`RETURNING`), not re-read. | Data | `TestEnvelopeDecisions_AnswerWhatWasDecided` (unit (mock) only: the `RETURNING` lists are checked by the storage typecheck of `make check`) |
| grant/one-pending | While a proposal of an organization waits for a decision, another `ProposeEnvelope` for it MUST be refused (`FailedPrecondition`) and write nothing; once the backoffice decided it, the organization proposes again. Read, then written: see Gap 3. | Data | `TestProposeEnvelope_OnePendingPerOrganization` |
| grant/bounded-lists | No read MUST return an unbounded list: `ListEnvelopeProposals` answers the oldest 200 waiting proposals (deciding them brings the next ones up) and `GetMyEnvelopes` the organization's newest 100 versions. With one waiting proposal per organization (`grant/one-pending`), the table grows only by the backoffice's decisions. | Performance | the `LIMIT` of `ListPendingEnvelopes` and `ListOrgEnvelopes` (`proto/queries/grant_query.proto`) |
| grant/replay-safe-reads | An `UNAVAILABLE` answered by a read, before the call wrote anything (`GetOrgEnvelope`, `GetMyEnvelopes`, `ListEnvelopeProposals`, `ProposeEnvelope`'s waiting-proposal check), MUST be marked replay-safe (`grpcerr.ReplaySafe`), so a w17 client sends the call again; one a write answered MUST NOT be. | Failure & configuration | `TestUnavailable_ReplaySafeOnlyBeforeAWrite` |
| grant/acl-required | The backoffice's methods MUST be refused unless they are in the deployed ACL lock. For a request acting in NO organization, that is the plugin's whole check: it does not itself require `realm_permissions` to hold the method there, so whether an organization's role reaches a request with no active organization is decided by the gateway's ACL resolution alone (the auth plugin's). Inside an organization `grant/realm-decides` applies on top. | Security | `TestRealmOnlyNeedsTheACL` (the lock half; the no-organization ACL resolution is the auth plugin's) |
| grant/seed-contract | A fixture that writes `status = 'approved'` and `approved_slot = 'approved'` MUST be the organization's approved envelope, read publicly and held to one per organization, exactly as an approval leaves it. | Data | `TestEnvelopeStatementsUseTheContractValues` (the values only: it holds the statements and the index to them; that a seeded row is read and that the index refuses a second one is **unit (mock) only** — a live test seeds an approved envelope, reads it with `GetOrgEnvelope`, and asserts a second seeded approved row for the organization is refused) |
| grant/safe-fields | Links MUST be absolute https (http only for localhost) without credentials; a colour #rrggbb; a host a lower-case DNS name. A proposal breaking a rule MUST be refused, and the public read MUST serve no field of an approved envelope that breaks one (a row seeded by fixture is checked nowhere else): the field is left out, the envelope stays. An approved row without a name (`display_name` blank) MUST be read as no envelope (`found = false`). | Security | `TestCheckFields`, `TestGetOrgEnvelope_LeavesOutAFieldThatBreaksTheRules`, `TestGetOrgEnvelope_ANamelessApprovedRowIsNotFound` |

## Seeding an approved envelope

The backoffice decides an envelope by approving a proposal. A project that
decides it at deploy time instead, with a fixture (an organization the
deployment itself creates), writes the row exactly as `ApproveEnvelope`
leaves it. A fixture file (`fixtures/<domain>/<name>.json`, in the domain the
plugin is activated in) is a JSON array of rows:

```json
[
  {
    "model": "grant.Envelope",
    "pk": ["<uuid>"],
    "fields": {
      "org_id": "<the organization>",
      "status": "approved",
      "approved_slot": "approved",
      "display_name": "Acme",
      "decided_at": "2026-10-26T00:00:00Z"
    }
  }
]
```

(`grant` is the activation's name; use yours.)

- `status: "approved"` is what the public read (`GetOrgEnvelope`) shows, and
  `approved_slot: "approved"` is what the unique `(org_id, approved_slot)`
  index holds to one per organization. Both are required: a row approved
  without the slot is shown, but escapes the one-approved rule.
- `decided_by` is left out (NULL: no operator decided it); an empty string
  is not a UUID and the row is refused. `decided_at` is set.
- One per organization. To replace a seeded envelope, write the previous one
  with `status: "superseded"` and `"approved_slot": null` — what an approval
  does to its predecessor — and the new one as above, both in the SAME
  fixture file. Rows of one model are written in file order and the index is
  checked per statement, so the superseded row comes FIRST: the other way
  round, the new row meets the old one still holding the slot and the apply
  is refused. Across files the order is the files' names, not the rows'
  meaning.
- A fixture is re-applied on every deploy (an upsert by `pk`), so it keeps
  writing what it says. Once the backoffice approves a newer proposal for a
  seeded organization (which supersedes the seeded row), the next apply would
  make the seeded row approved again and is refused by the index — and the
  whole group with it. Decide a seeded organization's envelope in one place:
  either the fixture alone, or, after the first approval by the backoffice,
  change the seeded row in the fixture to `superseded` with
  `"approved_slot": null`.
- The other fields are not checked when the fixture is applied: a proposal
  is held to `grant/safe-fields` (links absolute https, a colour `#rrggbb`, a
  host a lower-case DNS name) when it is written. The public read holds a
  seeded row to the same rules and leaves out any field that breaks one, so a
  bad link is simply missing from the page — keep to the rules. A seeded row
  with a blank `display_name` is read as no envelope at all (`found = false`).

- `status` is an enum column (`EnvelopeStatus`, stored by value name): a
  value that is not one of the four is refused by the database. A fixture is
  applied around the storage handler, so the state machine
  (`grant/lifecycle`) does not check it — a fixture can write any of the four
  states, which is what makes seeding possible; keep to the shapes above.

The VALUES are the public contract — what a fixture writes. The handlers
name them (`StatusApproved`, `ApprovedSlot`, `StatusSuperseded` in
`src/handlers`; a project cannot import them, the handlers are staged into
it), and `TestEnvelopeStatementsUseTheContractValues` holds the plugin's own
statements to them.

## Gaps

1. The verified host is the organization's claim until the backoffice approves the version; nothing checks DNS.
2. The envelope of a host is two reads — the auth plugin's host binding, then the organization's envelope here.
3. One waiting proposal per organization is checked by a read before the insert, not by an index: two proposals of one organization racing each other can both land (no column holds a "pending slot" to index, as `approved_slot` does for the approved one). The window is one request's length; a loop of proposals is refused.

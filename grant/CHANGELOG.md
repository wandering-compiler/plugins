# grant — changelog

## 0.3.0

### The release of the 0.3 line

The release of the 0.3 line, with no change since 0.3.0-rc.3. It requires the SDK
v0.3.0 and w17 0.3.0: a project on the line's release candidates moves with
`w17ctl codegen-version v0.3` and `w17ctl sdk update --version v0.3.0`.

## 0.3.0-rc.3

### The gateway's keys come from the SDK

The plugin names no `x-w17-*` metadata key of its own: it reads the ones it
needs through the SDK's constants and readers (`principal`), so the key names
stay a wire detail of the SDK.

## 0.3.0-rc.2

### Requires the 0.3 SDK

`requires_sdk` names the SDK release of the 0.3 line. 0.3.0-rc.1 still named
v0.1.0-rc.73, so `w17ctl plugin dev` pinned an engine of another line.

### Typed request metadata

The plugin reads and writes request metadata through the SDK's typed
interface (`lib/reqmeta`) instead of grpc-go's metadata API. It needs the
w17 0.3 SDK and codegen.

A refusal's operator copy (the gRPC status message) is prefixed with the
method the call serves, read from the call (`grpcerr.User`), instead of a
name the handler spelled out.

## 0.3.0-rc.1

### golang.org/x/net 0.64.0

The plugin builds with golang.org/x/net 0.64.0 (and the golang.org/x
modules it needs), which fixes GO-2026-7051: excessive CPU use in IDNA
processing on an outgoing HTTP request.

## 0.2.0

### The manifest names the SDK its handlers need

`plugin.yaml` now declares `requires_sdk: v0.1.0-rc.73`, the sdk/go version the
plugin's Go handlers are built against. A project whose sdk/go pin is older
is told at codegen to move it; a console refuses to sign a release of a
plugin with Go handlers that does not say this.

### A refusal a person reads is a translatable sentence

The refusals an organization or the backoffice reads carry a stable code and a sentence from the plugin's `msgids:`. A project's catalogs carry those sentences for translation. The refusals are: no organization named, a backoffice action from inside an organization, an envelope field that cannot be shown, a proposal already waiting, and an approval that raced another. The status message keeps the operator's text.

## 0.1.0

### Built with Go 1.27

The plugin's modules now declare `go 1.27.0`, and any sandbox image it ships
builds on `golang:1.27-alpine`. A project that vendors it needs Go 1.27 or newer, which
w17 0.1.0 generates for and builds with.

### Licensed under MIT

The plugin's manifest names MIT, the license of the repository (it named
Apache-2.0 before; the repository had no license file).

## 0.1.0-rc.6

### The public envelope is not rate-limited (requires w17 ≥ 1.18)

- `GetOrgEnvelope` declares `public_limit: none`: every invitation and
  co-brand sign-in page reads it, and a limit per address refused an office
  behind one address. The envelope is public by intent.

## 0.1.0-rc.5

### Approving or rejecting answers the whole version

`ApproveEnvelope` and `RejectEnvelope` answer the version they decided with its organization, fields, `proposed_at`, `decided_at` and decision note. The approve answer used to carry only id, organization and status, the reject answer had no organization. No request changes.

### A seeded envelope without a name is not served

`GetOrgEnvelope` answers `found = false` for an approved envelope whose `display_name` is blank. A proposal could never be nameless; a row seeded by fixture could, and was served as a co-brand with no name on it.

### An envelope not yet decided says so

`EnvelopeRow.decided_at` is declared `(w17.field).null`: a proposed envelope has no decision, and a generated query that can fill a field with SQL NULL must now say so. No wire or handler change.

### One waiting proposal per organization (read first)

`ProposeEnvelope` now answers `FailedPrecondition` while another proposal of the same organization waits for the backoffice. An organization that wants to change a waiting proposal waits until it is approved or rejected, then proposes again; a client that proposed repeatedly to "update" a proposal must stop doing so. `ListEnvelopeProposals` answers at most the oldest 200 waiting proposals and `GetMyEnvelopes` the newest 100 versions of the organization. The new storage read `GetPendingEnvelope` needs the activation's storage regenerated.

### An UNAVAILABLE answered before anything was done is replayed by w17 clients

The w17 SDK no longer replays a handler's `UNAVAILABLE` unless the handler marks it replay-safe (`grpcerr.ReplaySafe`). The plugin marks the ones it answers before the call changed anything (reads, lookups), so a w17 client still retries those; an `UNAVAILABLE` after a write is returned to the caller. Needs the SDK release that has `grpcerr.ReplaySafe`.

## 0.1.0-rc.4

### The organization envelope offered to other domains' services

- **`presets.rpc` (requires w17 ≥ 1.15).** The plugin offers `GrantService.GetOrgEnvelope` — an organization's approved name, logos and verified host — to other domains' services through the domain's private surface, for a product's sign-in on a co-brand host to show whose it is. Served only when the domain's `(w17.private_api)` confirms it.

## 0.1.0-rc.3

### The backoffice decides envelopes from inside an organization

- `ListEnvelopeProposals`, `ApproveEnvelope` and `RejectEnvelope` were refused to every request acting inside an organization, so a backoffice operator who is also a member of one (and is inferred into it when naming none) could not decide envelopes. They now act realm-wide for a credential holding the method realm-wide, wherever the request acts: the auth plugin's `realm_permissions` scope (auth 0.1.0-rc.38 or newer). An organization's own admins are refused as before.

### Seeding an approved envelope by fixture is documented

- `SPEC.md` gains "Seeding an approved envelope". It gives the fixture shape of an approved envelope: `status: "approved"`, `approved_slot: "approved"`, `decided_at`. It also says how to replace a seeded envelope: the previous one becomes `superseded` with `approved_slot` null, written before the new one. A fixture is re-applied on every deploy, so once the backoffice approves a newer envelope for a seeded organization, change the seeded row to `superseded` too, or the next apply is refused. These values are now a public contract: what a fixture writes.
- The public read (`GetOrgEnvelope`) now holds every approved envelope to the proposal's field rules (`grant/safe-fields`) and leaves out a field that breaks one; the envelope stays. A seeded row is checked nowhere else, so a `javascript:` link or a colour that is not `#rrggbb` no longer reaches the consent, invitation and sign-in pages — it is simply missing there.

## 0.1.0-rc.2

### Co-brand hosts moved to the auth plugin (read first)

`BindHost`, `UnbindHost`, `ListHosts` and `GetHostEnvelope` (`/grant/admin/hosts…`, `/grant/envelopes/hosts/{host}`) are gone, with the `HostBinding` table. A host decides which organization a request acts in, which `Authenticate` enforces, so the binding now lives there: the auth plugin's `org_hosts` (`PUT` / `DELETE /auth/admin/hosts/{host}`, `GET /auth/hosts/{host}` for the organization a host serves). A page on a co-brand host asks the auth plugin for the host's organization and reads its envelope with `GET /grant/envelopes/orgs/{org_id}`. Rebind any host through `org_hosts`; nothing copies the old rows.

## 0.1.0-rc.1

### Added

- **The grant plugin**: an organization's envelope (name, logos, verified host, links, colour, language, operator) proposed by the organization and approved or rejected by the backoffice — only an approved one is ever read, publicly, by organization or by co-brand host — and the co-brand hosts the backoffice binds to the organization they present. A newer approval supersedes the previous one; nothing is deleted.

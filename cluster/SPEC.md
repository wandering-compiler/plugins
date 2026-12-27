# cluster — behaviour specification

This document says what the `cluster` plugin does and what it must never do:
the security, consistency, performance and failure properties an application
built on it relies on. It is the reference the plugin's tests and the example
projects are measured against. A property listed here without a proof is a
gap, not a promise.

It covers plugin version 0.1.0-rc.19 and the unreleased changes in `changes/`.

## What the plugin is, and what it is not

`cluster` is a **placement broker** for a pool of workers. It has three
programs:

- the **control plane**: the handlers staged into the activating project. They
  keep the relay and worker registries, choose a relay, and hand the caller an
  address, a pinned certificate fingerprint and a single-use **ticket**;
- the **relay**: a separate binary built from the plugin (`cmd/relay`). It
  holds the queue, the capacity and the tickets in memory, is a certificate
  authority for its own workers, and proxies a caller's gRPC call to a worker
  without decoding it;
- the **worker library** (`lib/workerconn`): what a worker program links to
  enrol, renew its certificate, attach, and serve work over a reverse tunnel.

The plugin never sees the work. It has no task table, no task identity, no
result, no retry and no redelivery. One ticket buys one proxied gRPC call on
one worker, at most once; what the call does and what happens when it fails is
the caller's and the worker's business. Several properties that a job queue
would have to guarantee (results accepted once, poison-task quarantine, retry
limits) are therefore out of scope here, and the invariants below state the
narrower contract the plugin actually offers: **slots, not tasks**.

The plugin is activated once per pool under the pool's name
(`registered_as: codegen`, `registered_as: browser`), which prefixes its
tables. There is no organization or organization dimension anywhere in it.

## How to read it

- Every **invariant** is one MUST or MUST NOT statement about observable
  behaviour, with a stable id (`base/<name>`, `interaction/<a>-<b>-<name>`,
  `cluster/<name>`). Ids do not change when the wording does, so tests and
  examples can cite them.
- **Categories:** Security · Consistency & concurrency · Performance · Failure &
  configuration.
- **Proof** names the unit tests in `cluster/src/handlers`, `cluster/src/lib/…`
  and `cluster/src/cmd/relay` that demonstrate the invariant. The handler tests
  run against in-memory fakes of the generated storage clients, and against
  real relay servers stood up in-process over real TLS. The relay-side tests
  (`relaycore`, `relayserver`, `workerconn`, `cmd/relay`) exercise the real
  code paths, including real TLS handshakes and real tunnels, because the relay
  has no database. What only a database can enforce (a unique index, a CHECK
  constraint, an `UPSERT … ON CONFLICT`, a `WHERE id IN (…)` update) is marked
  **unit (mock) only** with what a live test would have to show. `none` means
  nothing proves it yet.
- The plugin declares **no REST endpoints** and **no events**. Every surface is
  gRPC (`ClusterService`, plus the generated `RelayQuery`/`RelayMutation`/
  `WorkerQuery`/`WorkerMutation` storage services and the admin preset that
  calls them). Who may call each RPC is decided by the project's gateway ACL;
  the plugin adds no authorization of its own except where stated.
- **Gaps / suspected defects** after each area are what the code does not
  enforce although the invariant requires it, found by reading the code. The
  ones re-checked against the code are collected under
  [Verified findings](#verified-findings).

## Features

| feature | default | requires | conflicts with |
|---|---|---|---|
| (base tier) | always | — | — |

The manifest declares no features. A ledger feature was once declared and was
removed before it shipped because nothing was staged behind it. Two contract
comments still refer to it (see `base` registry gap 3). No `go_files_combined`.

**Env knobs (control plane).** `client_cert_path`, `client_key_path`
(required; loaded and parsed as a pair at boot), `dial_timeout_seconds`
(default 5; `<= 0` uses 5). The claim window of a ticket is the relay's
`--ticket-ttl`, not a control-plane knob (finding 6).

**Relay configuration** (flags, each defaulted from a `RELAY_*` variable):
listeners `--listen` (management, 13444), `--attach-listen` (13446),
`--tunnel-listen` (13445), `--proxy-listen` (callers, 9000); `--proxy-address`
and `--control-plane-fingerprint` (required); `--internal-address` (optional:
the callers endpoint on the relay's own network, handed out beside
`--proxy-address` as `TaskGranted.internal_address`); identity `--cert/--key` or
`--identity-dir`; worker CA `--ca-cert/--ca-key` or `--identity-dir`;
`--capacity` (optional ceiling, 0 = none), `--max-worker-slots` (64, 1–65536:
the most slots one worker is credited with), `--max-queue` (1000, at least 1),
`--max-queue-per-caller` (0 = half of `--max-queue`; at most `--max-queue`),
`--ticket-ttl` (30s),
`--poll-interval` (3s), `--poll-timeout` (10s, at least twice the interval),
`--registration-code-ttl` (15m), `--worker-cert-lifetime` (30 days),
`--ban-set-max-age` (1h, at least 10m: how recently a control plane must have
delivered the ban set for a renewal to be granted),
`--drain-timeout` (15m; also the grace for work running on a tunnel whose
certificate expired). Subcommands `mint` and `issue-worker`.

**Sandbox.** `clusterrelay`: the relay image, minting its identity and worker
CA inside the container, with `RELAY_CONTROL_PLANE_FINGERPRINT` empty on
purpose so it refuses to start until set.

**Deploy block.** A relay service (only the callers port published), a worker
service whose image the project chooses, three identities minted at deploy time
(relay with CA, control plane, worker issued directly from the relay CA), and
a `register`/`unregister_sql` pair that maintains the live relay row `local`
(the upsert targets the unique index over `name` and `ended_key`; unregister
ends the row, as `DeleteRelay` does, and deletes nothing).
A check (`verify: lease`) runs `relay probe` on the network of the project's
new version before traffic moves to it: a real lease, so a relay no caller in
the stack can reach fails the deploy instead of going out green
(`interaction/deploy-verify-lease`).

**Running the relay in production.** The relay binary is `cmd/relay`; the
sandbox's Dockerfile builds it, and nothing about the image is dev-only — the
sandbox's wiring is (an identity minted in the container, lost on `down`).

- *Under a w17 deploy target* the deploy block does all of it: the stack
  builds `cmd/relay` into its own image, mints the three identities into
  volumes on every deploy (keeping existing ones), sets the control plane's
  `client_cert_path` / `client_key_path`, and upserts the relay row `local`.
- *In a hand-written stack* the same steps are the operator's, with the same
  image (`sandboxes/relay/Dockerfile`, built from the plugin directory after
  `w17ctl codegen`):
  1. a volume for the relay at `/var/lib/relay` (owned by uid 10001) and one
     per worker;
  2. `relay mint --dir /var/lib/relay --name relay --ca` — the relay's
     identity and worker CA; prints the relay's fingerprint;
  3. `relay mint --dir <dir> --name control-plane` — the control plane's
     client identity; its paths go to the storage service's
     `client_cert_path` / `client_key_path`
     (`<DOMAIN>_<ACTIVATION>_CLIENT_CERT_PATH` / `_CLIENT_KEY_PATH`) and its
     fingerprint to the relay's `RELAY_CONTROL_PLANE_FINGERPRINT`;
  4. `relay issue-worker --ca-cert /var/lib/relay/ca.crt --ca-key
     /var/lib/relay/ca.key --out <worker dir> --name <name>` per worker (or a
     registration code from the admin instead);
  5. run the relay with `RELAY_CERT`, `RELAY_KEY`, `RELAY_CA_CERT`,
     `RELAY_CA_KEY`, `RELAY_PROXY_ADDRESS` (what callers dial) and
     `RELAY_CONTROL_PLANE_FINGERPRINT`, publishing only the callers port;
  6. register the relay on the Relays page (its management address and the
     fingerprint from step 2).
  7. check it from where the callers run: `relay probe --management <management
     address> --relay-fingerprint <relay fingerprint> --identity <control-plane
     dir>` takes one real lease (ScheduleTask as the control plane, the grant's
     address dialled as a caller dials it, the ticket redeemed with a health
     call a worker answers) and exits non-zero when any step fails.

**Callers in the same stack.** A grant carries the public address
(`address`) and, from a relay told one, the address on its own network
(`internal_address`; the deploy block sets it to the relay's callers port on
the stack's network). A caller dials the internal one first and falls back to
the public one, each pinned to `cert_fingerprint`: `lib/relaydial.DialGranted`
does both. Dialled from inside the stack, the public address is the host's own
public IP, which Docker does not translate back into the stack: the packet
lands on the host firewall's INPUT chain (`docker_gwbridge`), and a
default-deny host drops it. A caller that dials `address` itself from inside
the stack needs the host rule `allow in on docker_gwbridge to any port
<published port>`.

**Worker environment.** One contract between the deploy block and a worker:
`workerconn.ConfigFromEnv(activation)` reads `W17_<ACTIVATION>_RELAY_ATTACH`,
`_RELAY_TUNNEL`, `_RELAY_FINGERPRINT`, `_IDENTITY_DIR`, `_WORKER_NAME` (the
names the deploy block sets on the worker service, held together by a test)
and the optional `_REGISTRATION_CODE`. Slots, engines and readiness are the
worker's own and set on the result.

**Admin preset.** Relays page (list, detail, create, update, delete — which
ends the relay, see `base/relay-ended-not-deleted`; actions
"Issue a registration code" with a secret result, and "Drain"). Workers page
(list, detail, no edit or delete; actions "Check for workers", "Ban", "Unban").

## Verified findings

Gaps confirmed by re-reading the code. Each is a defect to fix, or a contract
to state, before an example may claim the invariant; the invariant id says
which.

| # | finding | invariants | where |
|---|---|---|---|
| 1 | **Fixed.** The relay holding a reservation records its owner (a hash of the reserving caller: the signed-in user, or `internal` for a call with no principal) and answers a poll or cancel under any other owner exactly like an id it never issued: `expired` (`RESERVATION_UNKNOWN`), and a cancel that succeeds and leaves the place. The control plane sends the owner on every reservation call and refuses a relay that does not confirm the binding, so an older relay cannot hand out an unbound handle. An envelope that cannot be read, or names no user, is `UNAUTHENTICATED`. The handle's holder tag only turns the wrong caller away before a relay is dialled; being computable from the handle, it was not a binding on its own. As found: the reservation handle is a bearer credential that the plugin does not bind to the principal that created it. Any caller the ACL lets reach `GetReservation` collects the grant (address and ticket) of any handle it holds, and any caller of `CancelReservation` gives away another caller's place. The proto says the binding is the caller's job, but no hook or principal check exists for a project to use. Guessing is infeasible (256 random bits plus the relay id); the exposure is a leaked handle, for example in a log or a shared client. | `base/reservation-handle-bound` | `src/handlers/reservation.go` (`GetReservation`, `CancelReservation`, `resolveHandle`) |
| 2 | **Fixed.** `--max-queue` (default 1000) caps a relay's waiters: past it `Pool.Reserve` and `Pool.Wait` refuse with `QUEUE_FULL`, a control plane falls through to the next relay, and an all-full pool answers `NO_RELAY`; the cost of the linear scans is bounded by the cap. `--max-queue-per-caller` (default half of `--max-queue`) caps the places ONE caller holds in a relay's queue: the owner the control plane sends (the hash of the reserving caller, `resowner`) is now sent on `ScheduleTask` too, `Pool.Reserve` and `Pool.WaitFor` count queued places per owner (grants, cancellations, abandonment and drain free them), and past the share the relay refuses `RESOURCE_EXHAUSTED` with `CALLER_QUEUE_FULL` while other callers still queue. The control plane falls through on it and, when no relay took the request and one refused it so, answers `CALLER_QUEUE_FULL` itself rather than `NO_RELAY`. The empty owner (a control plane from before owners) is not counted. Remaining by design: the queue is still FIFO across callers inside their shares; all of a project's own code is one caller (`internal`), which the default of half the queue leaves room for. As found: nothing bounded the queue, per relay or per caller; a caller allowed `ReserveTask` could fill it and push every later caller back. | `base/queue-bounded`, `cluster/fairness` | `src/lib/relaycore/relaycore.go` (`Reserve`, `WaitFor`, `enqueueLocked`, `countQueuedLocked`); `src/lib/relayserver/relayserver.go` (`ScheduleTask`), `reservation.go` (`ReserveTask`); `src/handlers/schedule_task.go` (`ScheduleTask`), `reservation.go` (`ReserveTask`) |
| 4 | **Fixed.** A ban closes the banned worker's tunnel at once (the relay drops every tunnel no longer admitted when a set bans someone new), which cancels the work running on it: the proxied call ends `WORKER_LOST`. A tunnel also ends with the certificate it was opened with: at the earliest expiry along its verified chain it takes no new work and leaves the capacity, the work already running on it may finish within `--drain-timeout`, and the tunnel is then closed under whatever still runs (an idle one closes at once). A worker that renews opens a new tunnel with the new certificate while still answering on the old one, and the relay sends new work to the newer tunnel from the same key and lets the old one finish its calls (it closes with its last call, or at its own expiry plus the grace), so renewal costs neither capacity nor running work; a ban closes both. The admin's ban confirmation now says that running work is cancelled. As found: a ban ended the attach stream and stopped new work but neither the tunnel nor the running work; the tunnel was checked against bans and certificate validity only when accepted, so a tunnel opened before a ban (or before its certificate expired) stayed a connected backend until the worker hung up, while the confirmation said relays "drop their connections". | `base/ban-ends-running-work`, `base/tunnel-revalidated` | `src/lib/relayserver/tunnellistener.go` (`acceptTunnel`, `chainNotAfter`), `backends.go` (`Add`, `DropWhere`, `ExpireAt`), `src/lib/workerconn/serve.go` (`ServeTunnel`), `src/cmd/relay/main.go` (`OnBansChanged` wiring), `plugin.yaml` (ban `confirm`) |
| 5 | **Fixed.** (a) The set carries a version (`MAX(decided_at)`, sent as `w17-cluster-banned-version`) and a relay ignores a set older than one it has applied. (b) With `--identity-dir` the relay keeps the set in `bans.json` and loads it at start. A relay that holds no set (no identity directory, or none saved yet) fails closed: it refuses attach, tunnel, enrolment and renewal with `BAN_SET_UNKNOWN` (retryable, `UNAVAILABLE`) until a control plane delivers one; enrolment was added later — it checked only the key against the (empty) set, so a banned key holding a valid code was issued a fresh certificate in that window. (c) Every control-plane replica delivers the set to every registered relay, enabled or not, when it starts and again every 5 minutes (`KeepBansDelivered`), besides delivering it on each decision; a round that misses a relay is retried after 2 s, doubling up to the interval. A relay grants a renewal only if a control plane delivered the set within `--ban-set-max-age` (default 1 h, at least 10 min; a set loaded from disk does not count), and otherwise refuses `BAN_SET_STALE` (retryable), so a relay no control plane reaches, disabled or cut off, stops renewing within that bound. (d) A delivery's registry reads are bounded (`BanReadTimeout`, default 30 s), and the periodic delivery logs a change of state — a relay, or the registry read, that starts failing (with the error) and its recovery — while a decision's push logs every relay it did not reach; a relay's refusal (`BAN_SET_UNKNOWN`, `BAN_SET_STALE`, a refused tunnel) names the control plane as the one that owes it the set (`relayserver.BanSetSource`). Found later: the first delivery waited one interval, so a relay deployed with no set saved (a new environment) refused every worker past the deploy's lease check and the first deploy failed; and the reads ran with no deadline, so one statement that never returned (a database stalled on a full disk) held that delivery, and with it every later one, for good — the relay refused every worker ("no ban set received") until the control plane restarted — and the periodic delivery logged nothing, neither the failed read nor an unreachable relay. As found: the relay replaced its set wholesale with whatever arrived, unversioned, so an older set from another replica could lift a fresh ban; a restarted relay held no bans until first contact, and a banned key could attach and renew in that window; a disabled relay was never contacted (`ListEnabled`) and kept renewing. | `base/ban-reaches-every-relay`, `base/banned-key-cannot-renew` | `src/lib/workeradmit/workeradmit.go` (`SetBannedAt`, `KeepIn`, `HoldsBanSet`, `LastDelivered`), `src/lib/relayserver/enroll.go` (`Renew`), `workerattach.go` (`Attach`), `tunnellistener.go` (`acceptTunnel`), `src/handlers/decide_workers.go` (`pushBans`, `KeepBansDelivered`, `deliveryOutcome`), `src/lib/relayserver/bans.go` (`BanSetSource`), `src/plugin.go` |
| 6 | **Fixed (removed).** `ticket_ttl_seconds` was inert. The manifest described it as "how long a granted ticket stays claimable", but `RegisterPlugin` never read it and the generated config called it advisory, so an operator who set it changed nothing. The knob is gone from `plugin.yaml` and `EnvConfig`; the claim window is the relay's `--ticket-ttl`. | `cluster/boot-no-inert-knob` | `plugin.yaml` (`env`), from which `gen.EnvConfig` is generated |
| 7 | **Fixed.** A control-plane replica keeps ONE management connection per relay (`relayConn`, keyed by registry id, url and pin) and shares it across placements, reservations, polls, operator actions and the periodic ban delivery; a row edited to another url or pin gets a new connection at once, a failure retires the connection so the next call dials afresh, connections of ended (deleted) relays are closed at the next delivery, and a retired connection is closed only when the last call on it ends. Each connection's TLS configuration has its own session cache, so gRPC's reconnects resume instead of paying a full handshake (a resumed session is still held to the pin). The observed state (`RecordRelayReached`/`RecordRelayFailed`) is never waited for on a placement or poll: it is queued per relay (newest wins) and written by one background flush, in parallel per batch, and an unchanged state (reached, or failed with the same message) is written at most once per 30 s per replica; operator actions still write at once. The ban set is cached for 2 s and then revalidated by its version alone. Measured: 5 rounds of ScheduleTask + ReserveTask + GetReservation over 3 relays opened 35 connections before and 3 after; with every registry write stuck, placements complete and at most one write per relay is in flight. As found: every placement opened a new TLS connection (fresh `tls.Config`, no session cache) to every enabled relay and wrote one `UPDATE` per relay row before proceeding, each with a 5 s timeout; every poll opened another. | `base/placement-cost-bounded`, `base/observed-state-off-hot-path` | `src/handlers/relayconns.go` (`acquire`, `release`, `retire`, `pruneConns`, `observe`, `record`), `schedule_task.go` (`placeable`, `poll`), `reservation.go` (`GetReservation`), `src/lib/relaydial/relaydial.go` (`ClientTLS`) |
| 8 | **Fixed on the request path; the set itself stays unbounded (decided).** The complete set now travels once per version per relay connection: a relay answers every call that named a version with the version it holds (`w17-cluster-banned-held`), and the control plane then sends that relay the version alone (`w17-cluster-banned-version`, no `w17-cluster-banned`). A relay named a version newer than it holds refuses the call before it runs (`FAILED_PRECONDITION`, `BAN_SET_NEEDED`) and the control plane sends it again with the set, once (unary in `relayConn.Invoke`, the stream in `proxyOne`); a confirmed version counts as a delivery for `--ban-set-max-age`. A relay that never answers the held header (an older relay) gets the set on every call, as before. The held version is forgotten whenever the connection leaves Ready (a reconnect may reach another process at the same url and pin, e.g. a relay rolled back to a release that ignores a version sent alone), and the decision push and the 5-minute delivery always send the complete set. On the read side, a cache past its 2 s TTL reads `BanSetVersion` (one indexed `MAX`) and reads the set again only when the version moved. Measured: 200 bans (13 kB header), 10 rounds of ReserveTask + GetReservation sent the set on 30 of 30 calls before, once after. Decided, not pruned: the control plane does not know when a worker's certificates expire, and a pruned ban would let the key enrol again with a fresh registration code (enrolment refuses a banned key), so the Worker rows and the set keep every ban. What grows is one delivery per version per relay (and per replica start), not every call; an operator who must shrink it unbans keys whose machines are gone for good. As found: the whole set was read and sent in one header on every relay-bound call. | `cluster/lookups-indexed`, `cluster/ban-set-bounded` | `src/handlers/relayconns.go` (`outgoing`, `Invoke`), `cluster_service.go` (`cachedBans`); `src/lib/relayserver/bans.go` (`BanInterceptors`); `src/lib/workeradmit/workeradmit.go` (`BannedHeldHeader`, `Current`) |

## Per feature

### (base tier)

- **Purpose.** Everything the plugin does: the relay registry, placement, the
  relay's queue and tickets, the proxy, worker identity and admission, the ban
  registry, drain and shutdown. Always present. It is described below by area.
- **Adds.** Tables `Relay` (`name` SLUG, unique among live relays — the unique
  index is over `name` and `ended_key`; `url` CHECK `host:port`, no
  scheme, no IPv6 zone; `cert_fingerprint` CHECK 64 lowercase hex; `enabled`
  default true; observed `last_seen_at`, `last_error`; `removed_at` and
  `ended_key`, set when `DeleteRelay` ends the relay) and `Worker`
  (`cert_fingerprint` unique, the SPKI hash of the worker key; claims `name`,
  `device_id`; `state` ENROLLED or BANNED; `relay_id` indexed, a foreign key
  to `Relay`, ON DELETE RESTRICT; `decided_at`, `decided_by`). Queries `ListRelays`, `GetRelay`,
  `ListWorkers`, `GetWorker`, `FingerprintsByState`, `CountWorkersByState`.
  Mutations `CreateRelay`, `UpdateRelay`, `DeleteRelay`, `RecordRelayReached`,
  `RecordRelayFailed`, `RecordWorker` (UPSERT on fingerprint), `BanWorkers`,
  `UnbanWorkers`. Service `ClusterService`: `ScheduleTask` (server stream),
  `ReserveTask`, `GetReservation`, `CancelReservation`, `CheckWorkers`,
  `IssueRegistrationCode`, `BanWorkers`, `UnbanWorkers`, `DrainRelay`; the
  relay-only `ExchangeWorkers` and `RelayStats` answer Unimplemented on the
  control plane, and the control-plane-only `CheckWorkers`, `BanWorkers`,
  `UnbanWorkers` answer Unimplemented on a relay. Worker protocol
  (`workerpb`, not staged into the project): `WorkerEnrollment.Enroll`,
  `WorkerEnrollment.Renew`, `WorkerAttach.Attach`. No REST endpoints, no
  events, no MCP tools.
- **Requires / conflicts / combined files.** None. The ban and unban actions
  need a verified principal envelope carrying a user id at field 2 (the auth
  plugin's `AuthResp.user_id`), see `interaction/auth-cluster-decided-by`.

#### Relay registry

| id | invariant | category | proof |
|---|---|---|---|
| `base/relay-dialled-only-if-registered` | The control plane MUST dial only `url`s held in the registry, and for placement only rows with `enabled = true`. Nothing a caller sends may name a relay address. | Security | `TestRelayStore_ListEnabledAsksForEnabledOnlyAndMapsTheRow`. **Unit (mock) only** for the `enabled` predicate: a live test would disable a row and assert no placement and no dial reaches that relay. |
| `base/relay-pinned` | Every connection to a relay MUST verify the relay's leaf certificate against the row's `cert_fingerprint`, on full and on resumed TLS handshakes. A row with an empty pin MUST NOT be dialled. Chain validation is replaced by the pin, never by nothing. | Security | `TestDial_RefusesARelayThatIsNotThePinnedOne`, `TestPinnedVerifier_RefusesAnotherValidCertificate`, `TestPinnedConnectionVerifier_HoldsOnAResumedSession`, `TestDial_RefusesAnEmptyPin`, `TestScheduleTask_AnUnpinnedRowIsSkippedAndSaysWhy`, `TestPinnedVerifier_RefusesAnEmptyChain` |
| `base/relay-row-validated` | A `url` that is not a bare `host:port` (scheme, zone, bad port) and a `cert_fingerprint` that is not 64 lowercase hex MUST be refused at the write, by the request validation and by a CHECK constraint. | Failure & configuration | `TestARelayAddressTheFormAcceptsCanBeDialled`, `TestARelayFingerprintIsSixtyFourLowercaseHex` (the declared patterns). **Unit (mock) only** for the constraint: a live test would insert a row that bypasses request validation and expect the CHECK violation. |
| `base/relay-name-unique` | Two LIVE relays MUST NOT share a `name`; the guarantee comes from the unique index over `name` and `ended_key` (`''` on every live row). An ended relay MUST free its name. | Consistency & concurrency | `TestRelay_ANameIsUniqueAmongLiveRelaysOnly` (schema) |
| `base/relay-ended-not-deleted` | `DeleteRelay` MUST NOT delete the row. It MUST end the relay: stamp `removed_at` and set `ended_key` to the row's id, on a live row only, so ending twice changes nothing. Its name and request stay as they were. No statement of the plugin, and not the deploy's `unregister_sql`, deletes a row. | Consistency & concurrency | `TestDeleteRelay_EndsTheRelayAndDeletesNothing`, `TestNoStatementDeletesARow` (the declared statements). Live (temporary console, Postgres): an ended row stays with its columns and `ended_key = id`. |
| `base/ended-relay-invisible` | An ended relay MUST be invisible to every read: `ListRelays` (both forms) and `GetRelay` read `removed_at IS NULL`, so placement, the sweep, reservations (its handles read `expired`), registration codes, drain, the ban delivery, connection pruning and the admin's list and detail never see it. `UpdateRelay`, `RecordRelayReached` and `RecordRelayFailed` MUST NOT write an ended row. | Consistency & concurrency | `TestEndedRelaysAreInvisibleToEveryRead` (the declared statements); the paths that follow from `Get` answering not found: `TestGetReservation_GoneIsExpired`, `TestRelayStore_GetNotFoundBothWays`. Live: an ended relay is in neither list form and `GetRelay` misses it. |
| `base/worker-filed-under-live-relay` | `RecordWorker` MUST refuse a `relay_id` that names no live relay — `InvalidArgument`, `RELAY_ENDED`, on `relay_id` — and the sweep MUST read that as the relay failing, not as each worker refused. A `DeleteRelay` of the same relay MUST be ordered wholly before or after the write (the guard locks the live row). | Consistency & concurrency | `TestRecordWorker_RefusesAnEndedRelay`, `TestCheckWorkers_ARelayEndedMidSweepIsThatRelaysFailure`, `TestClassifyRecordError`. Live: recording under an ended relay is refused and writes no row. |
| `base/relay-reregistered-as-new-row` | Registering a relay again under the name of an ended one MUST create a NEW row (a new id) and MUST NOT revive the ended row, which stays as it ended; workers recorded under the old id keep pointing at the ended row until a sweep files them under the new one. | Consistency & concurrency | `TestRelay_ANameIsUniqueAmongLiveRelaysOnly` (schema: plain INSERT, index over `name` and `ended_key`). Live: create, end, create again with the same name gives two rows, one live. |
| `base/references-keyed` | `Worker.relay_id` MUST carry a foreign key to the activation's `Relay` (`fk: "@module.Relay"`), ON DELETE RESTRICT (`deletion_rule: BLOCK`). It is the only reference between the plugin's tables; `decided_by` is free text by design. | Consistency & concurrency | `TestWorker_RelayIDIsAForeignKey` (schema) |
| `base/observation-cannot-reconfigure` | `RecordRelayReached` and `RecordRelayFailed` MUST change only `last_seen_at` and `last_error`; they MUST NOT touch `url`, `cert_fingerprint` or `enabled`. A failure MUST NOT move `last_seen_at`; a success MUST clear `last_error`. | Consistency & concurrency | `TestRelayStore_RecordsReachedAndFailed` (request shape). The column lists are DQL only. |
| `base/observed-state-not-truth` | Scheduling MUST NOT read `last_seen_at` or `last_error`. Placement learns a relay's state by asking it. | Consistency & concurrency | `TestScheduleTask_PlacesOnTheLeastLoadedRelay`, `TestScheduleTask_FallsThroughAnUnreachableRelay` (placement driven by live stats) |
| `base/relay-service-path` | Every call to a relay MUST use the relay's own service path (`/w17.contrib.cluster.ClusterService/…`), not the staged package name of the activation. | Failure & configuration | `TestRelayService_IsTheServiceTheRelayRegisters`, `TestHandlers_NeverDialARelayThroughTheGeneratedClient` |
| `base/one-side-answers` | A method answered by one side MUST return Unimplemented on the other, never a plausible answer. | Failure & configuration | `TestHandlers_RelayOnlyMethodsAreUnimplemented`, `TestServer_CheckWorkersIsNotARelaysMethod` |

**Gaps / suspected defects**

1. **No audit of registry edits.** Rotating a relay's pin is described as
   "the audit trail a CA-issued swap would not leave", but the plugin keeps no
   history and emits no event: an edit overwrites the previous fingerprint and
   records neither who nor when.
2. **Fixed: delete is referential.** `DeleteRelay` used to delete the row and
   leave every `Worker.relay_id` that named it dangling, so `ListWorkers`
   showed ids that resolved to nothing until a sweep ran. It now ends the row
   (`base/relay-ended-not-deleted`), and `Worker.relay_id` is a foreign key
   (`base/references-keyed`), so the id always resolves — to the ended relay
   until the next sweep files the worker elsewhere.
3. **Fixed: stale contract comments.** `Relay` no longer promises history
   "if the ledger is on", `ScheduleTaskReq.label` says nothing records it, and
   the pin comments no longer call a row edit an audit trail (see gap 1).
4. **Unpaged lists.** `ListRelays` and `ListWorkers` return every row. The
   Workers page loads the whole fleet, including every banned worker ever
   recorded.

#### Placement (`ScheduleTask`)

| id | invariant | category | proof |
|---|---|---|---|
| `base/least-loaded-placement` | A placement MUST ask every enabled relay for fresh `RelayStats` and place on the relay with the lowest `(in_use + reserved + queued) / capacity`. A relay with zero capacity sorts last. Ties MUST rotate, so an idle pool spreads consecutive tasks across relays. | Performance | `TestScheduleTask_PlacesOnTheLeastLoadedRelay`, `TestScheduleTask_AQueueCountsAsLoad`, `TestScheduleTask_IdlePoolSpreadsAcrossRelays` |
| `base/unreachable-falls-through` | A relay that cannot be reached within `dial_timeout_seconds`, or that refuses with `RELAY_DRAINING`, `RELAY_MISCONFIGURED`, `QUEUE_FULL`, `CALLER_QUEUE_FULL` or (after its one resend with the set) `BAN_SET_NEEDED`, MUST be skipped for the next candidate. A black-holed relay MUST NOT hold the caller until its own deadline. | Failure & configuration | `TestScheduleTask_FallsThroughAnUnreachableRelay`, `TestScheduleTask_ABlackHoledRelayIsSkippedWithinTheDialTimeout`, `TestScheduleTask_SkipsADrainingRelay`, `TestScheduleTask_RelayDrainingIsFallThrough`, `TestScheduleTask_AFullQueueFallsThrough`, `TestReserveTask_AFullQueueFallsThroughThenNoRelay`, `TestFallsThrough_AFullQueue`, `TestAcquire_AShutDownConnectionIsUnreachable`, `TestPlacement_CallerQueueFull` |
| `base/answered-relay-is-final` | Once a relay has accepted the stream and answered (queued, or refused with any other reason), its answer MUST be final for that request: the control plane MUST NOT re-place it elsewhere, and a queued caller MUST NOT be migrated to another relay. | Consistency & concurrency | `TestScheduleTask_DoesNotRetryAfterARelayHasAnswered`, `TestScheduleTask_ACallerThatCannotBeReachedIsNotReplaced` |
| `base/grant-is-terminal` | `granted` MUST be the last event; the stream MUST close after it. A relay stream that ends without a grant MUST surface as an error, never as success. | Consistency & concurrency | `TestScheduleTask_GrantedEndsTheStream`, `TestScheduleTask_AStreamThatEndsWithoutAGrantIsAnError` |
| `base/relay-name-stamped` | Every `queued` and `granted` event MUST carry the relay's registry name, stamped by the control plane. A relay MUST NOT invent one. | Consistency & concurrency | `TestScheduleTask_StampsTheRelayNameOnEveryEvent`, `TestEndToEnd_TheGrantThatArrivesIsTheOneTheRelayMinted`, `TestEndToEnd_QueuePositionFlowsThroughTheProxy` |
| `base/caller-presence-holds-place` | A caller closing the stream (cancel, crash, deadline, `max_wait_seconds`) MUST give its queue place back at once, and MUST stop the search for a relay. A grant that crossed the cancellation MUST be released. | Consistency & concurrency | `TestScheduleTask_MaxWaitBoundsTheQueue`, `TestWait_ACancelledWaiterLeavesNothingBehind`, `TestServer_ScheduleTaskCallerLeavingIsTheCallersStatus`, `TestServer_ScheduleTaskSendFailureGivesThePlaceBack`, `TestReserveTask_TheCallerLeavingStopsTheSearch` |
| `base/no-relay-is-reasoned` | An empty pool, an unreadable registry, or every relay failing MUST answer Unavailable; an empty or all-failing pool (every queue full included) MUST carry the reason `NO_RELAY`, never one relay's `QUEUE_FULL`. When a relay refused the caller for its share of the queue and none took it, the answer MUST be `RESOURCE_EXHAUSTED` with `CALLER_QUEUE_FULL`. | Failure & configuration | `TestScheduleTask_EmptyPoolSaysWhatToDo`, `TestScheduleTask_NothingPlaceableIsUnavailable`, `TestScheduleTask_EveryQueueFullIsNoRelay`, `TestReserveTask_AFullQueueFallsThroughThenNoRelay`, `TestHandlers_AnUnreadableRegistryIsUnavailable`, `TestPlacement_CallerQueueFull` |
| `base/placement-cost-bounded` | One placement MUST cost a bounded, small number of round trips. It MUST NOT perform a full TLS handshake to every relay per request. | Performance | `TestRelayConns_OneConnectionPerRelayWhateverTheCalls`, `TestRelayConns_ANewPinOrAFailureGetsANewConnection`, `TestRelayConns_DeliveryReusesAndPrunes`, `TestClientTLS_ResumesWithinOneConnectionOnly`, `TestWithBans_CachesTheSetAndADecisionRefreshesIt`, `TestCachedBans_AnUnchangedVersionDoesNotReadTheSet`, `TestBans_TheSetTravelsOncePerVersion` |
| `base/observed-state-off-hot-path` | The observed-state cache MUST NOT add a database write per relay to every placement, and a placement MUST NOT wait for it; failures to write it MUST NOT fail the placement. | Performance | `TestPlacement_DoesNotWaitForTheObservedState` (every write stuck: placements complete, at most one write per relay in flight), `TestObserve_IsThrottledAndAChangeWritesAtOnce` (an unchanged state is written at most every 30 s per replica, a change at once, an operator action always). A caller leaving (cancel, deadline) is not recorded as the relay failing and retires no connection — including a relay's `DeadlineExceeded` that arrives at the caller's deadline before its context is marked done: `TestPlacement_ACallerLeavingIsNotARelayFailure`, `TestAcquire_ACallerLeavingKeepsAConnectionComingUp`, `TestObserve_TheCallersDeadlineBeforeItsTimerIsTheCallerLeaving`. Failure isolation: by construction (`record` discards the error). |

**Gaps / suspected defects**

1. **A grant whose delivery fails keeps its slot until the ticket expires.**
   If the relay's send of the `granted` event fails, the reservation has
   already been returned, so its claim window runs and the slot is held for
   up to `--ticket-ttl`. Bounded, but invisible to the caller who lost it.
2. **Connection reuse is per replica** (finding 7, fixed). Each control-plane
   replica holds one connection per relay; R replicas and M relays hold
   R × M connections, kept alive by keepalive pings.

#### Reservations (`ReserveTask`, `GetReservation`, `CancelReservation`)

| id | invariant | category | proof |
|---|---|---|---|
| `base/one-queue` | A reservation and a streaming wait MUST stand in the same relay queue, ordered by arrival, and receive slots under the same rule. | Consistency & concurrency | `TestServer_ReservationsQueueGrantAndCancel`, `TestReserve_QueuesAndPollReportsPositionThenGrant` |
| `base/reservation-handle-routes` | The control plane's handle MUST be `<relay_id>.<relay_reservation_id>.<holder_tag>` so that any replica routes a poll with no state of its own. A malformed handle MUST be InvalidArgument; a handle whose relay row is gone MUST read `expired` (`RESERVATION_UNKNOWN`). | Consistency & concurrency | `TestReserveTask_TheHandleRoutesThePollToTheRelayHoldingThePlace`, `TestGetReservation_AMalformedHandleIsInvalid`, `TestGetReservation_GoneIsExpired`, `TestGetReservation_StampsTheRelaysAnswer` |
| `base/reservation-handle-secret` | A reservation id MUST be 256 bits from a CSPRNG. An unknown, abandoned, cancelled, redeemed or expired reservation MUST read identically. | Security | `TestServer_GetReservationUnknownIsExpired` (uniform answer). Entropy: none. |
| `base/reservation-handle-bound` | Only the principal that created a reservation MUST be able to poll it, collect its grant or cancel it. A reservation made with no principal MUST be usable only with none. Any other caller MUST read it exactly as an unknown handle, and rewriting the handle MUST NOT get around that. | Security | `TestReservationHandle_BelongsToItsHolder`, `TestReservationHandle_AReTaggedHandleIsRefusedByTheRelay`, `TestReservationHandle_AnInternalHandleIsNotASignedInCallers`, `TestReservationHandle_HolderKindsDoNotCollide`, `TestReservationHandle_AnEnvelopeWithNoUserIsRefused`, `TestReservationHandle_AnUnreadableEnvelopeIsRefused`, `TestReserveTask_ARelayThatDoesNotBindIsSkipped`, `TestReserveTask_AnOldRelayIsNamedBehindALaterRefusal`, `TestWith_ReplacesAnEarlierOwner`, `TestServer_AReservationAnswersOnlyItsOwner`, `TestServer_NoOwnerIsNoConfirmation`, `TestReserve_OnlyItsOwnerReachesTheReservation`, `TestPoll_AStrangersPollDoesNotKeepAReservationAlive`, `TestPoll_AStrangersPollDoesNotStartTheClaimWindow` |
| `base/abandonment` | A reservation not polled within `--poll-timeout` MUST be released, queue place or unseen grant alike. A poll MUST keep it alive. | Failure & configuration | `TestPoll_AnUnpolledReservationIsAbandoned`, `TestPoll_KeepsAReservationAlive`, `TestPoll_AnUnseenGrantIsReturnedWhenItsClientStopsPolling` |
| `base/claim-window-starts-when-seen` | A grant's ticket expiry MUST start when a poll first returns it, not when the slot was granted. Every later poll MUST return the same grant until it is redeemed or expires. | Consistency & concurrency | `TestPoll_TheClaimWindowStartsWhenTheGrantIsFirstReturned`, `TestPoll_AReturnedGrantExpiresUnclaimed`, `TestGetReservation_QueuedThenGranted` |
| `base/unreachable-is-not-expired` | A poll that cannot reach the relay MUST be an error, not `expired`. A transient failure MUST NOT cost a client its place. | Failure & configuration | `TestGetReservation_AnUnreachableRelayIsNotExpired` |
| `base/cancel-idempotent` | `CancelReservation` MUST give back the place or the unredeemed grant, and MUST succeed for an unknown or already gone handle. | Consistency & concurrency | `TestCancelReservation_FreesThePlace`, `TestCancel_ReleasesTheSlotOrThePlace`, `TestCancelReservation_GoneAndMalformed` |
| `base/reserve-falls-through` | `ReserveTask` MUST fall through exactly the failures `ScheduleTask` falls through, and MUST treat a refusal about the request as final. | Failure & configuration | `TestReserveTask_ANotHereRefusalFallsThrough`, `TestReserveTask_ARefusalAboutTheRequestIsFinal`, `TestReserveTask_AFailureWithoutAReasonIsUnreachable`, `TestReserveTask_EveryRelayFailingIsNoRelay`, `TestReserveTask_NoPlaceableRelayIsNoRelay`, `TestReserveTask_DrainingRelaysAreSkippedAndTheirQueueExpires` |

**Gaps / suspected defects**

1. **Poll cost** (finding 7, fixed). A poll reuses the relay's shared
   connection and carries the ban-set version alone; the ban set's version is
   read at most once per 2 s per replica, the set only when it moved.
2. **A disabled relay still serves its reservations.** `resolveHandle` uses
   `Get`, which ignores `enabled`. That is reasonable (the place exists), but
   it is not stated. A disabled relay receives bans like any other
   registered relay: on each decision, every 5 minutes, and through these
   polls.
3. **Every caller without a principal is one caller.** A request that
   carries no principal envelope is held as `internal` — meant for the
   project's own code, which is one caller. A project that serves
   `ReserveTask`, `GetReservation` or `CancelReservation` on a route its
   gateway lets through without an auth method (the ACL allows it) makes
   every anonymous caller that same holder: one reservation owner, so a
   leaked handle can be polled, collected and cancelled by any other
   anonymous caller, and one `--max-queue-per-caller` share bounds the whole
   unauthenticated surface together rather than each caller.
   `base/reservation-handle-bound` holds to the letter (a principal-less
   reservation is usable only without one); binding anonymous callers apart
   needs an identity the plugin does not have. Put these RPCs behind an auth
   method when the callers are not the project's own code.

#### Relay queue, capacity and tickets (`relaycore`)

| id | invariant | category | proof |
|---|---|---|---|
| `base/ticket-single-use` | A ticket MUST be redeemable exactly once, at the relay that minted it, before its expiry. A replayed, expired or invented ticket MUST get one identical refusal (`TICKET_NOT_REDEEMABLE`). | Security | `TestClaim_IsSingleUseAndIndiscriminate`, `TestTunnel_ATicketIsSpentOnFirstUse`, `TestTicketPicker_AnInventedOrSpentTicketIsRefused` |
| `base/ticket-entropy` | A ticket MUST be 256 bits from a CSPRNG. Entropy failure MUST stop the relay rather than mint a weaker ticket. | Security | none (`randomID` panics by construction; untested) |
| `base/grant-targets-one-waiter` | A freed slot MUST go to the head of the queue alone. Two waiters MUST NOT both receive it. | Consistency & concurrency | `TestWait_AFreedSlotGoesToExactlyOneWaiter`, `TestWait_QueuesThenGrantsWhenTheSlotComesBack` |
| `base/capacity-from-fleet` | Capacity MUST be the sum of the slots of attached, admitted and ready workers, capped by `--capacity` when set. A relay with no such worker MUST grant nothing. | Consistency & concurrency | `TestWait_AnEmptyRelayGrantsNothing`, `TestSetCapacity_CeilingCapsTheFleet`, `TestSetCapacity_AttachingAWorkerPromotesTheQueue`, `TestBackends_CapacityIsTheSumOfTheFleet`, `TestAttachment_CapacityNeedsApprovalAndReadinessBoth` |
| `base/shrink-revokes-nothing` | Capacity shrinking below what is held MUST stop new grants and MUST NOT revoke an outstanding grant or running work. | Consistency & concurrency | `TestSetCapacity_ShrinkingStopsGrantingAndRevokesNothing` |
| `base/unclaimed-ticket-returns-slot` | A ticket not redeemed within `--ticket-ttl` MUST return its slot and promote the next waiter. | Failure & configuration | `TestWait_AnUnclaimedTicketReturnsItsSlot`, `TestPoll_AReturnedGrantExpiresUnclaimed` |
| `base/slot-released-once` | The slot of a redeemed ticket MUST be returned exactly once when its proxied call ends, however it ends, both to the pool and to the worker that ran it. | Consistency & concurrency | `TestTicketPicker_ReleaseIsExactlyOnce`, `TestTunnel_TheSlotComesBackWhenTheCallEnds`, `TestBackends_ReleaseReturnsTheSlot`, `TestHandler_ADeadBackendIsWorkerLostAndReleased` |
| `base/position-only-falls` | A queued caller MUST be told its 1-based position on every change, and the position MUST never rise. An immediate grant MUST produce no position event. | Consistency & concurrency | `TestWait_PositionUpdatesAsTheQueueShortens`, `TestWait_ImmediateGrantReportsNoPosition` |
| `base/stats-separate-held` | `RelayStats` MUST report running and promised slots separately, and the queue, so a control plane counts promised slots as load. | Performance | `TestStats_SeparatesRunningFromReserved`, `TestServer_RelayStatsReportsThePoolAndTheFleet`, `TestEndToEnd_RelayStatsReportsThePool` |
| `base/queue-bounded` | The queue MUST have a bound (`--max-queue`, at least 1): past it a new waiter, polled or streaming, MUST be refused `RESOURCE_EXHAUSTED` with `QUEUE_FULL`. Only waiters count: an immediate grant never queues, and a promoted, cancelled or abandoned waiter MUST free its place. A single caller MUST NOT be able to grow relay memory without limit: past `--max-queue-per-caller` places of one owner it MUST be refused `RESOURCE_EXHAUSTED` with `CALLER_QUEUE_FULL`. | Performance | `TestReserve_TheQueueIsBounded`, `TestWait_TheQueueIsBoundedAndAGrantFreesAPlace`, `TestServer_AFullQueueIsQueueFull`, `TestNew_RefusesANegativeQueueLimit`, `TestNew_ZeroQueueLimitIsTheDefault`. Per caller: `TestReserve_OneOwnerHoldsAtMostItsShare`, `TestWaitFor_CountsAgainstTheOwnersShare`, `TestNew_PerOwnerShare`, `TestDrain_ForgetsEveryShare`, `TestServer_ACallerPastItsShareIsCallerQueueFull`, `TestPlacement_CallerQueueFull`, `TestParseConfig_PerCallerShare` |
| `base/state-is-volatile` | Queue, tickets, reservations and registration codes MUST live in memory only and MUST be lost on restart. A restarted relay MUST NOT honour a ticket, reservation or code minted before it. The ban set is the exception: it is kept in `--identity-dir` when there is one, and a relay without a set admits, enrols and renews no worker (`base/banned-key-cannot-renew`, `base/enrol-checks-before-spending`). | Failure & configuration | none (by construction; no restart test). Ban set: `TestKeepIn_SurvivesARestart`, `TestKeepIn_ASavedSetIsHeldButIsNotADelivery` |

**Gaps / suspected defects**

1. **Fairness is a share, not a scheduler** (finding 2, fixed). One caller
   holds at most `--max-queue-per-caller` places per relay, but the queue is
   FIFO across callers within their shares, and all of a project's own code
   (no principal) is one caller.
2. **Linear queue bookkeeping.** `positionLocked` and `notifyLocked` scan the
   whole queue under the pool mutex on every poll and every mutation; the
   queue bound caps that cost.

#### Proxy (callers listener)

| id | invariant | category | proof |
|---|---|---|---|
| `base/proxy-needs-ticket` | A call reaching the proxy without a ticket MUST be refused (`TICKET_MISSING`) before any worker is picked. | Security | `TestTicketPicker_NoTicketIsRefused`, `TestTunnel_NoTicketIsRefused` |
| `base/proxy-tls` | The callers listener MUST serve TLS 1.3 only, with the relay certificate whose fingerprint the grant carried, so the caller can pin it. A grant MUST NOT be issued by a relay that cannot name its work address and fingerprint (`RELAY_MISCONFIGURED`), and the refusal MUST NOT take a slot. | Security | `TestServer_AMisconfiguredRelayRefusesWithoutTakingASlot`, `TestScheduleTask_AMisconfiguredRelayRefusesWithAReason`, `TestServe_TheWholeRelayCarriesWorkEndToEnd` |
| `base/proxy-opaque-payload` | The proxy MUST forward frames without decoding them, preserving order, half-close, caller cancellation and the worker's status, message and reason. | Consistency & concurrency | `TestHandler_AUnaryCallRoundTripsWithItsMetadata`, `TestHandler_AServerStreamArrivesInOrder`, `TestHandler_TheCallersCloseSendReachesTheWorker`, `TestHandler_CallerCancellationReachesTheWorker`, `TestHandler_AWorkerErrorKeepsItsCodeMessageAndReason`, `TestHandler_APickerRefusalReachesTheCallerAsIs` |
| `base/message-cap` | Every hop MUST cap a single message at `MaxMessage` (256 MiB) in both directions; a message under the cap but above gRPC's default MUST cross. | Performance | `TestHandler_AMessageOverTheDefaultCapCrosses`, `TestTunnel_AMessageOverTheDefaultCapCrossesBothWays` |
| `base/no-worker-returns-slot` | A redeemed ticket with no admitted ready worker to run it MUST be refused (`NO_WORKER`) and its slot returned at once. A worker whose tunnel fails to open the call MUST be reported `WORKER_LOST` and its slot returned. | Failure & configuration | `TestTicketPicker_NoWorkerReturnsTheSlot`, `TestHandler_ADeadBackendIsWorkerLostAndReleased` |
| `base/proxy-strips-gateway-owned` | The proxy MUST NOT forward a key only a gateway may write (`principal.IsEdgeReservedKey`: `x-w17-*` — the identity envelope and scopes —, `w17-label-*`, `w17-tx-id`, `w17-conn-id`, and their grpc-gateway spellings `grpcgateway-*` / `grpc-metadata-*`), whatever its case: the callers port is an edge (any principal the ACL lets reserve holds a ticket), and a worker built from the SDK pieces that read those keys believes them only because every edge strips a client's copy. Every other header of the caller MUST travel unchanged. A worker MUST still treat the caller's remaining metadata as the caller's word, not as a verified identity. | Security | `TestHandler_GatewayOwnedKeysStopAtTheRelay`, `TestHandler_TheKeysThePickerConsumedStopAtTheRelay` |
| `cluster/run-settings-relays-word` | The run settings a worker receives (`w17-cluster-run-<key>`) MUST be the reservation's (`ReserveTaskReq.run`), every copy the caller sent dropped; a reservation naming a key the relay does not forward, or a value over 64 bytes, MUST be refused (`RUN_SETTING_INVALID`) without taking a slot. | `TestServer_TheRunSettingsReachTheWorkerAsTheRelaysWord`, `TestServer_ReserveTaskRefusesARunSettingItDoesNotForward`, `TestClaimRun_*` |
| `base/no-automatic-redelivery` | Neither the relay nor the control plane MUST re-run a call on another worker after it was handed to one. A retry is a new placement by the caller. | Consistency & concurrency | `TestHandler_ADeadBackendIsWorkerLostAndReleased` (no retry on the proxy), `TestScheduleTask_DoesNotRetryAfterARelayHasAnswered` |

**Gaps / suspected defects**

1. **Fixed: the spent ticket and every gateway-owned key stop at the relay.**
   The picker names the headers it consumed (`tunnel.Backend.Consumed`) and
   the proxy removes them before forwarding
   (`TestHandler_TheKeysThePickerConsumedStopAtTheRelay`,
   `TestTunnel_ACallReachesTheWorkerAndComesBack`). It also removes every key
   only a gateway may write (`base/proxy-strips-gateway-owned`): a ticket
   holder could send `x-w17-user`, `x-w17-scope-org_id`,
   `w17-label-account_kind` or `w17-tx-id` and the worker received them as
   if a gateway had. Every other header still reaches the worker, an
   authorization header the caller sent included: a caller must not send a
   machine the deploy enrolled credentials meant for another service, and a
   worker must not read a principal from what remains.
2. **No connection limit on the callers port.** It is the only port the deploy
   block publishes. TLS handshakes are bounded at 20 s, but nothing limits
   concurrent unauthenticated connections or failed ticket attempts per
   address.

#### Worker enrolment and certificates

| id | invariant | category | proof |
|---|---|---|---|
| `base/regcode-single-use` | A registration code MUST be redeemable once, before its expiry (default 15 min), at the relay that minted it. Unknown, spent and expired codes MUST get one identical refusal (`REGISTRATION_CODE_INVALID`). | Security | `TestRedeem_IsSingleUse`, `TestRedeem_ExpiresAndIsIndiscriminate`, `TestEnroll_ACodeIsSingleUse`, `TestRun_ARefusedCodeStops` |
| `base/regcode-entropy-and-at-rest` | A code MUST carry 120 random bits. The relay MUST hold only its SHA-256, and the control plane MUST NOT store it. It is shown once, as a secret action result. | Security | `TestIssue_CodesAreDistinctAndReadable`, `TestIssueRegistrationCode_TheCodeIsTheRelays` (pass-through only). Hash-only storage: none. |
| `base/enrol-proves-key` | Enrolment MUST verify the CSR's signature and issue a certificate for that key only, with the client-auth usage, chained to this relay's CA. The private key MUST NOT leave the worker. | Security | `TestEnroll_ACodeBuysACertificateForTheWorkersKey`, `TestParseCSR_RefusesGarbageAndAForgedSignature`, `TestRun_EnrolsWithACodeThenAttaches` |
| `base/enrol-checks-before-spending` | A malformed request, an enrolment while the relay holds no ban set, a banned key and an unrecordable claim MUST be refused **before** the code is spent, in that order (ban before claims). With no ban set the refusal MUST be `BAN_SET_UNKNOWN` (`UNAVAILABLE`), and the worker MUST retry it with the same code rather than stop. | Consistency & concurrency | `TestEnroll_AMalformedRequestDoesNotSpendTheCode`, `TestEnroll_RefusedWhileTheRelayHoldsNoBanSet`, `TestEnrolmentFinal_ABanSetNotYetReceivedIsRetried`, `TestEnroll_ABannedKeyIsRefused`, `TestEnroll_ABannedKeyHearsTheBanBeforeItsClaims`, `TestEnroll_AClaimTheRegistryCannotRecordIsRefused` |
| `base/cert-short-lived` | A worker certificate MUST expire (default 30 days) and MUST NOT outlive the CA. | Security | `TestIssueClientCert_LifetimeIsPositiveAndBoundedByTheCA` |
| `base/renew-same-key-same-ca` | Renewal MUST require a presented, unexpired certificate from this relay's CA and a CSR for the same key. It MUST keep the worker id (the SPKI hash) stable. | Security | `TestRenew_KeepsTheIdentity`, `TestRenew_Refusals`, `TestRenew_AMalformedRequestIsInvalidArgument`, `TestRun_RenewsBeforeExpiryKeepingTheIdentity`, `TestWorkerID_IsStableAcrossRenewal`, `TestCA_VerifyRefusesAnotherCAAndExpiry` |
| `base/banned-key-cannot-renew` | A banned key MUST NOT renew, at any relay, at any time after the ban was taken. A relay MUST NOT renew while it holds no ban set, nor when no control plane has delivered one within `--ban-set-max-age`. | Security | `TestRun_ABannedWorkerCannotRenew`, `TestKeepRenewed_ABanStopsTheLoop`, `TestRenew_NeedsARecentlyDeliveredBanSet`, `TestRenew_TheDefaultBanSetAgeIsAnHour`, `TestRenew_AfterARestartTheSavedBanRefusesTheKey`, `TestKeepIn_SurvivesARestart`, `TestBanWorkers_DeliversTheSetToEveryRelayAtOnce`, `TestKeepBansDelivered_ReachesEveryRelayOnASchedule`, `TestServe_RefusesToStartMisconfigured` (`--ban-set-max-age` floor). **Bound, not zero:** a relay no control plane can reach may renew a key banned after its last delivery for up to `--ban-set-max-age`. |
| `base/identity-files-protected` | Relay keys, the CA key and worker keys MUST be written owner-only and atomically: each file whole or not at all (temp file, sync, rename), the key before its certificate, so a failed or interrupted write leaves nothing, a whole key alone, or the pair — never a truncated file. A corrupt or half-written identity MUST be reported, never silently replaced. | Security | `TestLoadOrCreateIdentity_KeyIsNotWorldReadable`, `TestLoadOrCreate_AWriteFailingHalfwayLeavesNothing`, `TestLoadOrCreateWorkerKey_ACorruptKeyIsReportedNotReplaced`, `TestSaveWorkerCertificate_RefusesAndReplacesAtomically`, `TestLoadOrCreateCA_RefusesAHalfWrittenCA`, `TestLoadOrCreateIdentity_RefusesAHalfWrittenIdentity` |
| `base/issue-worker-needs-existing-ca` | The `issue-worker` subcommand MUST issue from an existing CA and MUST NOT mint one. | Failure & configuration | `TestIssueWorker_RefusesToMintACA`, `TestIssueWorker_FromAMountedCA`, `TestIssueWorker_Refusals` |

**Gaps / suspected defects**

1. **No limit on outstanding codes or on enrolment attempts.** Codes are
   minted only on an operator's request, so this is low risk; but the attach
   listener accepts certificate-less handshakes from anyone, and `Enroll`
   attempts are not rate-limited per address.
2. **`issue-worker` bypasses the ban set.** A deploy issuing a worker
   certificate directly from the CA does not consult bans. The ban is by key
   and the deploy generates a new key, so this is a fresh identity, not a
   bypass of an existing ban; it is stated here so it is not mistaken for
   one.

#### Worker attach, tunnels and the fleet (`relayserver`)

| id | invariant | category | proof |
|---|---|---|---|
| `base/worker-identity-is-the-key` | A worker MUST be identified only by the SPKI fingerprint of the key its TLS handshake proved. `name` and `device_id` MUST authorise nothing. | Security | `TestWorkerID_IsStableAcrossRenewal`, `TestMet_LatestClaimsWin` |
| `base/attach-needs-relay-cert` | Attach MUST refuse a connection with no certificate or with a certificate from another relay's CA. The tunnel listener MUST require and verify a relay-CA certificate, and MUST fail closed if built without that rule. | Security | `TestAttach_WithoutACertificateIsUnauthenticated`, `TestAttach_AnotherRelaysCertificateIsRefused`, `TestServeTunnels_APlainConnectionIsRefusedAndClosed`, `TestServeTunnels_FailsClosedOnAListenerThatDoesNotVerify`, `TestServeTunnels_AFailedHandshakeIsRefused`, `TestTunnel_OnlyThisRelaysUnbannedWorkersBecomeBackends` |
| `base/worker-pins-relay` | A worker MUST pin its relay by fingerprint on enrolment, attach and tunnel, on full and resumed handshakes, and MUST refuse to run with no pin. | Security | `TestRun_RefusesARelayThatIsNotThePinnedOne`, `TestRun_RefusesWithNoRelayPin`, `TestServeTunnel_Refusals` |
| `base/ban-bites-connected-worker` | A ban MUST stop a connected worker receiving new work at the next pick, and MUST end its attach stream within one check interval. A banned worker's new tunnel MUST be refused. | Security | `TestTicketPicker_SkipsABannedWorker`, `TestTunnel_RevokingAWorkerStopsItReceivingWork`, `TestBackends_TakeSkipsAWorkerThatIsNoLongerAdmitted`, `TestAttach_ABanWhileAttachedEndsTheStream`, `TestServeTunnels_ABannedWorkersTunnelIsRefused`, `TestServe_ABanOnAManagementCallRemovesTheWorker` |
| `base/ban-ends-running-work` | A ban MUST close the banned worker's tunnel, and SHOULD end the work running on it, or the contract MUST say it does not. | Security | `TestBackends_DropWhereClosesTheSelectedTunnels`, `TestBackends_DropWhereUnderARunningCallReleasesItsSlot`, `TestHandler_ATunnelClosedMidCallEndsTheWorkAndIsWorkerLost`, `TestOnBansChanged_RunsWithTheNewSet`, `TestServe_ABanOnAManagementCallRemovesTheWorker`, `TestBackends_ABanDuringTheOverlapClosesBothTunnels`. The work running on the tunnel is cancelled and its caller sees `WORKER_LOST`. |
| `base/tunnel-revalidated` | A tunnel MUST stop being a backend when the certificate it was opened with (or its CA) expires: no new work and no capacity from then, running work at most `--drain-timeout` more, then the tunnel closes. | Security | `TestServeTunnels_AnExpiredCertificatesTunnelStopsBeingABackend`, `TestBackends_ExpiryClosesAnIdleTunnelAtOnce`, `TestBackends_ExpiryLetsRunningWorkFinishThenCloses`, `TestBackends_ExpiryGraceEndsWorkStillRunning`, `TestBackends_AnOldTunnelsExpiryLeavesItsReplacement`, `TestChainNotAfter_IsTheEarliestInTheChain`, `TestBackends_AReplacedTunnelStillEndsWithItsCertificate`. A renewed worker keeps serving across the old expiry: `TestTunnel_ARenewedWorkerKeepsServingAcrossTheOldExpiry`, `TestBackends_ANewerTunnelTakesNewWorkAndTheOldOneFinishesItsOwn`, `TestServeTunnel_ADroppedTunnelIsRedialledWhileARetiredOneFinishes` |
| `base/attach-expiry-ends-stream` | An attach stream MUST end when the worker's certificate expires, so the worker reconnects with the renewed one. | Security | `TestAttach_CertificateExpiryEndsTheStream`, `TestRun_StopsOnceTheCertificateRunsOutUnrenewed` |
| `base/capacity-needs-admission-and-readiness` | A worker MUST contribute capacity only while admitted, attached, holding a tunnel and reporting READY. A worker that announces DRAINING or UNHEALTHY MUST never be counted ready, and MUST keep its tunnel for the work already running. | Consistency & concurrency | `TestAttachment_CapacityNeedsApprovalAndReadinessBoth`, `TestBackends_AnUnadmittedWorkerAddsNoCapacity`, `TestAttach_AnnouncedDrainingIsNeverReady`, `TestAttach_AWorkerThatStartsDrainingIsNeverCountedReady`, `TestBackends_DrainingTakesNoWorkButKeepsItsTunnel`, `TestBackends_ATunnelWithoutAnAnnouncementCarriesNothing`, `TestAttach_ReadinessDrivesCapacityForTheLifeOfTheStream` |
| `base/worker-slots-bounded` | A worker's declared slots MUST be bounded, and the relay's reported capacity MUST NOT overflow. | Security | `TestAttach_SlotsAboveTheCapAreHeldToIt`, `TestServer_RelayStatsCapacityDoesNotWrap`, `TestParseConfig_MaxWorkerSlots` |
| `base/pick-most-room` | A redeemed ticket MUST go to the admitted ready worker with the most free slots, MUST NOT exceed any worker's declared slots (counted across all its tunnels, a retired one finishing calls included), and MUST alternate between equals. | Performance | `TestBackends_TakePrefersTheWorkerWithTheMostRoom`, `TestBackends_ARenewedWorkersOldCallsStillCountAgainstItsSlots`, `TestBackends_AStaleReleaseDoesNotFreeTheNewTunnel` (most room and the slot bound; no test has two workers with equal room, so alternation is unproven) |
| `base/reconnect-generations` | A worker reconnecting MUST replace its old tunnel (for new work; an old tunnel still running calls finishes them) and attachment. A late unwind of the old one MUST NOT erase the new profile, free a slot booked on the new tunnel, or remove the new tunnel. | Consistency & concurrency | `TestAttach_AReconnectSurvivesTheOldStreamsUnwind`, `TestBackends_AStaleReleaseDoesNotFreeTheNewTunnel`, `TestBackends_AStaleClearDoesNotEraseTheNewAttachment`, `TestBackends_AStaleStatusDoesNotOverwriteTheNewAttachment`, `TestBackends_AnOldTunnelClosingKeepsTheNewOne` |
| `base/dead-tunnel-leaves` | A tunnel that dies (hang-up, black hole, no HTTP/2) MUST stop being a backend and MUST remove its capacity, without deadlocking the relay. | Failure & configuration | `TestTunnel_ADeadTunnelStopsBeingABackend`, `TestBackends_ADeadTunnelLeavesTheCapacity`, `TestTunnel_ABlackHoledTunnelStopsBeingABackend`, `TestTunnel_ARelayThatNeverSpeaksHTTP2EndsTheWorkersTunnel`, `TestTunnel_ABlackHoledRelayEndsTheWorkersTunnel`, `TestBackends_AWorkerHangingUpDoesNotDeadlockTheRelay`, `TestClientOverConn_ADeadTunnelFiresTheHookOnceAndIsNeverRedialled` |
| `base/capacity-publish-ordered` | Concurrent fleet changes MUST leave the pool with the current total. A stale publish MUST NOT overwrite a newer one. | Consistency & concurrency | `TestBackends_ConcurrentChangesPublishTheCurrentTotal`, `TestBackends_CapacityChangesArePublished` |
| `base/keepalive-compatible` | Every hop MUST ping on one schedule that every server accepts, so an idle tunnel survives and a dead one is detected. | Failure & configuration | `TestKeepalive_ClientsPingNoFasterThanServersAllow`, `TestTunnel_AnIdleTunnelSurvivesTheRelaysPings` |
| `base/claims-recordable` | A new worker whose name or device id is over 128 characters, invalid UTF-8, or contains a control or format character MUST be refused at enrolment (`WORKER_CLAIM_INVALID`). An already enrolled worker's claims MUST be sanitized, not refused. | Failure & configuration | `TestCheckClaims`, `TestSanitizeClaim`, `TestEnroll_AClaimTheRegistryCannotRecordIsRefused`, `TestAttach_AClaimTheRegistryCannotRecordIsSanitizedNotRefused`, `TestRun_AnUnrecordableClaimEndsBeforeEnrolling`, `TestRun_AnEnrolledWorkerWithAnOverLongNameKeepsAttaching` |
| `base/banned-worker-still-seen` | A banned worker that keeps attaching MUST still be reported to the control plane. | Security | `TestAttach_ABannedWorkerIsRefusedButStillSeen`, `TestAttach_ABannedWorkerWithAnOverLongClaimIsStillSeen` |

**Gaps / suspected defects**

1. **A ban cancels running work, without a grace** (finding 4, fixed). A
   ban is a security decision, so the banned worker's tunnel is closed at
   once and its callers see `WORKER_LOST`; certificate expiry, which is
   routine, gives running work `--drain-timeout` instead.
2. **A worker sees the work in clear.** TLS ends at the relay and is
   re-established on the tunnel; the relay and the worker both see the
   payload. That is inherent to the design, but a project that places
   sensitive input must treat every enrolled machine as trusted with it.

#### Worker registry and bans (control plane)

| id | invariant | category | proof |
|---|---|---|---|
| `base/record-keeps-decision` | `RecordWorker` MUST be idempotent by fingerprint. It MUST refresh `relay_id` and MUST NOT change `state`, `decided_at`, `decided_by`, `name` or `device_id` of an existing row, so a sweep never lifts a ban. | Security | `TestWorkerStore_RecordCarriesTheRelayAndTheClaims` (request shape). **Unit (mock) only:** a live test would ban a worker, sweep again with different claims, and assert `state = BANNED` and the original claims. |
| `base/decision-by-verified-caller` | A ban or unban MUST be recorded under the user id of the verified principal, never one taken from the request. With no principal it MUST be refused. | Security | `TestDecideWorkers_RecordsTheSignedInCaller`, `TestDecideWorkers_RefusesWithoutACaller`, `TestDecideWorkers_EmptySelectionAndRefusedDecision` |
| `base/decide-selection-whole` | `BanWorkers`/`UnbanWorkers` MUST resolve every selected id before writing, so a selection holding an id the registry does not hold decides nothing and is refused `NOT_FOUND` naming that id; a registry that cannot be read MUST refuse the decision (`UNAVAILABLE`). | Consistency & concurrency | `TestDecideWorkers_AStaleIDDecidesNothing`, `TestWorkerStore_ExistsReadsTheRow`. Race-free by construction: worker rows are never deleted. |
| `base/ban-set-on-every-call` | Every control-plane call to a relay MUST carry the ban set's version, and the complete set in `w17-cluster-banned` unless that relay confirmed holding the version (`w17-cluster-banned-held`); an empty set MUST travel as an empty value. A relay named a version newer than it holds without the set MUST refuse the call before it runs (`BAN_SET_NEEDED`), and the control plane MUST send it again with the set. A reconnect MUST forget what the relay said it holds, and the decision push and periodic delivery MUST send the complete set. | Security | `TestEveryRelayCallCarriesTheBanSet`, `TestBans_TheDeliveryAlwaysSendsTheSet`, `TestBans_AReconnectForgetsTheHeldVersion`, `TestCheckWorkers_BansReachTheRelay`, `TestWithBans_RoundTrips`, `TestBans_TheSetTravelsOncePerVersion`, `TestBans_ARelayBehindIsSentTheSet`, `TestBans_AnOldRelayGetsTheSetEveryTime`, `TestBanInterceptors_AVersionAloneNeedsTheSetHeld`, `TestCurrent_ConfirmsOnlyAHeldVersion`, `TestUnbanWorkers_TheEmptySetReachesTheRelay` (the empty set across a real gRPC hop) |
| `base/ban-set-fails-closed` | A ban set that cannot be read MUST refuse the call. It MUST NOT be sent as empty. | Security | `TestWithBans_AnUnreadableBanSetRefusesTheCall`, `TestHandlers_AnUnreadableBanSetRefusesEveryCall`, `TestWorkerStore_AnUnreadableBanSetIsAnError`, `TestCheckWorkers_RefusesWithNoRegistry` |
| `base/absent-header-changes-nothing` | A relay MUST replace its ban set with a received set, and MUST leave it unchanged when the header is absent. Only the pinned control plane can reach the interceptor that applies it. | Security | `TestBansFrom_EmptyIsAnAnswerAbsentIsNot`, `TestSetBanned_ReplacesRatherThanMerges`, `TestBanInterceptors_ApplyOnlyWhatWasSent`, `TestBanServerOptions_ApplyTheBanSetOnUnaryAndStreamingCalls` |
| `base/ban-reaches-every-relay` | A ban MUST take effect at every relay that could admit or renew that key, and a newer ban set MUST NOT be overwritten by an older one. | Consistency & concurrency | `TestSetBannedAt_AnOlderSetIsIgnored`, `TestKeepIn_KeepsANewVersionOfAnUnchangedSet`, `TestWorkerStore_DecideNeverLowersTheVersion`, `TestWorkerStore_LaggingDecisionsDoNotShareAVersion`, `TestWorkerStore_BannedAndEnrolledAskForTheirState`, `TestBanWorkers_DeliversTheSetToEveryRelayAtOnce`, `TestKeepBansDelivered_ReachesEveryRelayOnASchedule`, `TestKeepBansDelivered_DeliversWhenItStarts`, `TestKeepBansDelivered_RetriesARelayThatCameUpLater`, `TestPushBans_ReportsAMissedRelay`, `TestKeepBansDelivered_StopsWithItsContext`, `TestRegisterPlugin_TheBanDeliveryStopsAtShutdown`, `TestSetBannedAt_AnIgnoredOlderSetStillCountsAsADelivery`, `TestKeepBansDelivered_AStalledRegistryReadDoesNotStopTheSchedule`, `TestPushBans_LogsAChangeOfState`, `TestPushBans_AnEphemeralPortIsNotANewFailure`. **Unit (mock) only;** a control plane sending no version (`w17-cluster-banned-version` absent) is applied unordered, as before. |
| `base/ban-is-global` | A key banned through any relay's row MUST be refused at every relay. | Security | `TestWorkerStore_BannedAndEnrolledAskForTheirState` (no relay filter in the request) |
| `base/sweep-isolates-failures` | `CheckWorkers` MUST report an unreachable relay and continue; MUST skip and count a worker refused for its own data; MUST blame the relay for a refusal of a relay-supplied field; and MUST abort, without blaming any relay, when the registry cannot write. | Failure & configuration | `TestCheckWorkers_AnUnreachableRelayIsReportedNotFatal`, `TestCheckWorkers_AWorkerTheRegistryRefusesDoesNotHideTheFleet`, `TestCheckWorkers_ARelayTheRegistryRefusesIsTheRelaysFailure`, `TestCheckWorkers_ARefusedFingerprintIsTheRelaysFailure`, `TestCheckWorkers_ARegistryOutageKeepsWhatTheSweepFound`, `TestCheckWorkers_ARegistryWriteFailureIsNotTheRelays`, `TestCheckWorkers_AnAbortStillLogsTheWorkersAlreadyRefused`, `TestCheckWorkers_EveryWorkerOfARelayRefusedIsSaidAboutTheRelay`, `TestClassifyRecordError` |
| `base/sweep-sanitizes` | The control plane MUST sanitize every reported claim before recording it, whatever the relay version, and MUST skip a worker without a fingerprint. | Failure & configuration | `TestCheckWorkers_ClaimsTheRelayDidNotSanitizeAreSanitizedHere`, `TestCheckWorkers_SkipsAWorkerWithoutAFingerprint` |
| `base/sweep-counts-honest` | `discovered` MUST be the enrolled count after minus before, never negative; two concurrent sweeps MUST NOT both count the same worker as new. | Consistency & concurrency | `TestCheckWorkers_Counts`. **Unit (mock) only** for concurrency: a live test would run two sweeps at once and assert the sum of `discovered` equals the rows created. |
| `base/registration-code-one-relay` | `IssueRegistrationCode` MUST target exactly one registered relay and MUST return the fingerprint the control plane pinned on that connection, not the one the relay reports. | Security | `TestIssueRegistrationCode_ExactlyOneRelay`, `TestIssueRegistrationCode_TheCodeIsTheRelays`, `TestIssueRegistrationCode_UnreachableAndRefused`, `TestServer_IssueRegistrationCode` |

**Gaps / suspected defects**

1. **Propagation is bounded, not instant** (finding 5, fixed). A relay a
   control plane cannot reach hears of a ban when it is next reached (every
   5 minutes while reachable); meanwhile it refuses renewals once its set is
   older than `--ban-set-max-age`. A relay that holds no set at all admits
   no worker until one arrives.
2. **Decision history is overwritten.** `decided_at`/`decided_by` hold only
   the last decision; an unban erases who banned. No event records either.
3. **A ban needs a sweep first.** A worker can only be banned once a
   `CheckWorkers` has recorded it. Between enrolment and the first sweep there
   is nothing to ban from the admin.
4. **The ban set is unbounded** (finding 8, decided). It travels once per
   version per relay connection, not on every call, but it keeps every ban
   ever taken: the control plane cannot tell which banned keys can no longer
   attach.
5. **Two decisions can still share a version, rarely.** The version is the
   newest `decided_at`, and a relay applies a set at a version equal to the
   one it holds (it cannot tell which of two sets read at one version is the
   later read). Replicas whose clocks lag the newest decision move their
   decision past it by 1 ms plus a random whole number of microseconds, so
   two concurrent lagging decisions share a version about once in a thousand
   (with fixed 1 ms they always did). When they do, the set one replica read
   between the two commits can replace the newer one at a relay, lifting the
   other decision's ban until the next set any replica sends that relay — its
   next management call (each replica's set cache lives at most 2 s) or the
   5-minute delivery. A unique version needs the decision write itself to
   take it (a column or a locked counter), which this release does not do.

#### Drain and shutdown

| id | invariant | category | proof |
|---|---|---|---|
| `base/drain-keeps-promises` | Draining MUST refuse new waits and reservations (`RELAY_DRAINING`), MUST release every queued place at once, and MUST keep every outstanding grant and running call. It is one-way until restart. | Failure & configuration | `TestDrain_RefusesNewWorkReleasesTheQueueAndKeepsPromises`, `TestDrain_AGrantedReservationKeepsItsGrant`, `TestDrain_AQueuedReservationIsToldToPlaceAgain`, `TestDrain_Twice`, `TestServer_DrainExpiresPolledPlacesAndRefusesNewOnes`, `TestServer_ScheduleTaskOnADrainingRelayIsRelayDraining`, `TestServe_DrainRefusesNewPlacements` |
| `base/drain-selection-whole` | `DrainRelay` on the control plane MUST resolve every id before touching any relay, so one stale id drains nothing; an unreachable relay MUST be reported, not fatal. | Consistency & concurrency | `TestDrainRelay_OneStaleIDDrainsNothing`, `TestDrainRelay_UnknownIDIsNotFound`, `TestDrainRelay_UnreachableRelaysAreReportedSorted`, `TestEndToEnd_DrainRelayDrainsTheRelay` |
| `base/sigterm-drains-bounded` | On SIGTERM a relay MUST drain, wait until nothing is held or `--drain-timeout` passes, then stop each server within a bounded time. | Failure & configuration | `TestShutdown_DrainsWaitsForTheWorkThenStops`, `TestShutdown_IsBounded` |

**Gaps / suspected defects**

1. **Work still running at the drain timeout is cut.** The supervisor's kill
   timeout must exceed `--drain-timeout` plus the stop timeouts; the deploy
   block does not derive one from the other.

#### Configuration that must fail at boot

| id | invariant | category | proof |
|---|---|---|---|
| `base/boot-control-plane-identity` | `RegisterPlugin` MUST refuse to start without `client_cert_path` and `client_key_path`, or when they do not parse as a matching key pair. | Failure & configuration | `TestRegisterPlugin_RefusesAnUnusableConfiguration`, `TestRegisterPlugin_NeedsARegistryAndClients`, `TestDial_RefusesAnUnusableClientIdentity` |
| `base/boot-relay-required` | A relay MUST refuse to start without `--proxy-address` or `--control-plane-fingerprint`, without an identity, without a worker CA, with both explicit and minted identity or CA, with `--poll-timeout` under twice `--poll-interval`, or with `--max-queue` under 1. | Failure & configuration | `TestServe_RefusesToStartMisconfigured`, `TestServe_ExplicitCertificateAndCA`, `TestNew_RefusesAConfigThatCannotWork`, `TestParseConfig_RefusesAQueueBelowOne` |
| `base/boot-relay-env-strict` | A set `RELAY_*` variable that does not parse (a negative count, a duration without a unit, trailing characters) MUST refuse the start, unless its flag was given explicitly. A stray argument MUST refuse the start. | Failure & configuration | `TestParseConfig_RefusesAMalformedVariable`, `TestParseConfig_AnExplicitFlagExcusesItsOwnVariable`, `TestParseConfig_RefusesAStrayArgument`, `TestParseConfig_ReadsTheEnvironment`, `TestParseConfig_Defaults`, `TestParseConfig_HelpIsUsageWhateverTheEnvironment` |
| `base/boot-failure-releases-ports` | A start that fails part-way MUST close every listener it had bound. | Failure & configuration | `TestServe_AFailedStartReleasesWhatItBound` |
| `base/control-plane-pinned-by-relay` | A relay's management listener MUST accept only the client certificate whose fingerprint is `--control-plane-fingerprint`, on full and resumed handshakes, and MUST log the presented and expected fingerprints on refusal. | Security | `TestServe_ManagementRefusesAnyOtherControlPlane`, `TestRegisterPlugin_AnotherIdentityIsRefusedByTheRelay`, `TestRegisterPlugin_TheRegisteredHandlerReachesAPinnedRelay`, `TestControlPlaneRefused_NamesThePinAndWhereItIsSet` |

**Gaps / suspected defects**

1. Fixed: a negative `dial_timeout_seconds` is refused at boot. Zero stays the
   5 s default, because the configuration's zero value is also what an unset
   field reads as (`TestRegisterPlugin_RefusesAnUnusableConfiguration`,
   `TestRegisterPlugin_DialTimeoutDefaults`).
2. Fixed: `--control-plane-fingerprint` must be 64 hex characters at boot
   (case and surrounding space normalised; openssl's colon form refused). It
   used to start and refuse every control plane
   (`TestServe_RefusesToStartMisconfigured`).
3. Fixed: `ticket_ttl_seconds`, which was accepted and ignored, is removed (finding 6).

---

## Across features

The plugin has a single tier, so this section covers the surfaces of the
plugin that share state or override each other, and the platform pieces and
other plugins it meets.

### Interaction matrix

| | ScheduleTask | Reservations | Ban registry | Drain | Relay registry | Second activation | auth plugin | deploy block |
|---|---|---|---|---|---|---|---|---|
| **ScheduleTask** | — | one queue | bans on every call | falls through | `ListEnabled` | separate tables | — | — |
| **Reservations** | one queue | — | bans on every poll | queued places expire | `Get` ignores `enabled` | handles name a relay id | — | — |
| **Ban registry** | | | — | — | disabled relays get no bans | separate ban sets | `decided_by` | `issue-worker` |
| **Drain** | | | | — | not persisted | — | — | relay restart undoes it |
| **Relay registry** | | | | | — | separate tables | — | `local` row upsert |

### Interaction invariants

| id | surfaces | MUST hold | proof |
|---|---|---|---|
| `interaction/schedule-reserve-one-queue` | ScheduleTask × Reservations | A streaming wait and a polled reservation on one relay share one FIFO queue and one capacity. Neither may overtake the other, and a slot freed by one goes to the head of the queue whichever kind it is. | `TestServer_ReservationsQueueGrantAndCancel`, `TestWait_AFreedSlotGoesToExactlyOneWaiter` (no test mixes the two kinds) |
| `interaction/bans-every-relay-call` | Ban registry × every relay-bound RPC | ScheduleTask, ReserveTask, GetReservation, CancelReservation, CheckWorkers, IssueRegistrationCode and DrainRelay each take the ban set first (from a per-replica cache of at most 2 s, revalidated by its version) and refuse when it cannot be read; a stale set is never sent in place of a failed read. A decision through a replica drops its cache and pushes a freshly read set to every relay; a decision through another replica reaches this replica's calls within 2 s, and a relay ignores an older version. The set itself rides only to a relay that does not hold its version (`base/ban-set-on-every-call`). | `TestEveryRelayCallCarriesTheBanSet`, `TestHandlers_AnUnreadableBanSetRefusesEveryCall`, `TestBans_TheSetTravelsOncePerVersion` |
| `interaction/drain-reservations-place-again` | Drain × Reservations | A queued reservation on a draining relay reads `expired` with `RELAY_DRAINING` once, then is forgotten. A granted one keeps its grant. A new reservation falls through to another relay. | `TestDrain_AQueuedReservationIsToldToPlaceAgain`, `TestDrain_AGrantedReservationKeepsItsGrant`, `TestReserveTask_DrainingRelaysAreSkippedAndTheirQueueExpires` |
| `interaction/registry-disable-bans` | Relay registry × Ban registry | A disabled relay keeps running and keeps renewing certificates. Disabling a relay MUST NOT leave a banned key able to renew there. | `TestBanWorkers_DeliversTheSetToEveryRelayAtOnce` (every ban or unban is delivered to every registered relay, enabled or not, at once; best effort) |
| `interaction/registry-delete-reservations` | Relay registry × Reservations | Ending a relay (`DeleteRelay`) turns its outstanding handles into `expired` on the next poll, while the relay itself keeps the places until abandonment. | `TestGetReservation_GoneIsExpired`, `TestCancelReservation_GoneAndMalformed` |
| `interaction/activation-activation-isolation` | Two activations of the plugin | Two pools in one project (for example `codegen` and `browser`) have separate tables, separate registries and separate ban sets. A relay registered in one pool is never dialled by the other, and a worker banned in one is not banned in the other. | none. A live test would activate the plugin twice, register one relay per pool, and assert placement, bans and admin pages stay within their pool. |
| `interaction/auth-cluster-decided-by` | auth × Ban registry | `BanWorkers`/`UnbanWorkers` read the user id from the gateway's verified principal envelope (field 2). Without a principal (no auth plugin, or an unauthenticated route) every decision is refused. | `TestDecideWorkers_RecordsTheSignedInCaller`, `TestDecideWorkers_RefusesWithoutACaller` |
| `interaction/gateway-acl-only-gate` | Gateway ACL × every RPC | The plugin authorizes no caller itself: ScheduleTask, the reservation RPCs, IssueRegistrationCode, CheckWorkers, DrainRelay and the registry mutations are protected only by the project's ACL. A project MUST gate the operator RPCs (registration codes, drain, ban, relay CRUD) to operators, and MUST NOT expose them to the callers that place work. | none (live only) |
| `interaction/deploy-registers-local` | deploy block × Relay registry | A deploy upserts the live row `local` with the minted fingerprint, refreshes it on re-mint, and ends it (never deletes it) when the environment stops deploying the relay; a later deploy registers a new live `local`. | none (live only) |
| `interaction/deploy-verify-lease` | deploy block × ScheduleTask × workers | Before traffic moves to a new version, the deploy takes one real lease from that version's network: ScheduleTask with the control plane's certificate at the registered management address, the grant's address dialled (internal first) pinned to its fingerprint, the ticket redeemed with `grpc.health.v1`, which every `workerconn` worker answers unless the project registers its own. Any failure fails the deploy. The probe sends no ban set (an empty one would lift every ban). | `TestProbe_TakesARealLease`, `TestProbe_FailsWithoutAWorker`, `TestProbe_RefusesAWrongPin`, `TestRegisterHealth`; the render: platform `TestRender_PluginCheckRunsBeforeTheSwitch` |
| `interaction/deploy-issue-worker-fresh-key` | deploy block × Ban registry | A worker issued by `issue-worker` gets a new key and therefore a new identity, so a ban on the previous worker's key does not carry to it. | `TestIssueWorker_ANewWorkerIsANewIdentityAndEscapesNoBan` (a new state directory is a new key the ban set admits; re-issued into its own directory the worker keeps its key and its ban) |

### Cross-cutting invariants

#### Delivery semantics

| id | MUST hold | proof |
|---|---|---|
| `cluster/slots-not-tasks` | The plugin hands out slots. It MUST NOT be relied on for task identity, result delivery, deduplication or retries. One ticket buys at most one proxied call on one worker. | `TestTunnel_ATicketIsSpentOnFirstUse` |
| `cluster/at-most-once-per-ticket` | A call MUST reach at most one worker, once. If the worker or its tunnel fails mid-call, the caller gets an error (`WORKER_LOST`, or the transport's status), the slot is returned, and nothing is re-run. Whether the work ran partly is unknown to the plugin; a retry is a new placement and may run the work twice, so the work must be idempotent or the caller must deduplicate. | `TestHandler_ADeadBackendIsWorkerLostAndReleased`, `TestHandler_CallerCancellationReachesTheWorker` |
| `cluster/no-concurrent-double-run` | Two workers MUST NOT run the same ticket. A ticket cannot be claimed twice, and a claimed ticket is bound to one picked worker. | `TestClaim_IsSingleUseAndIndiscriminate`, `TestTicketPicker_ReleaseIsExactlyOnce` |
| `cluster/time-to-claim-not-time-to-run` | A ticket's expiry MUST bound only the gap between the grant and the call. A running call MUST NOT be cut by any plugin timer; it holds its slot until its connection ends. | `TestTunnel_TheSlotComesBackWhenTheCallEnds` (no wall-clock cap); none for a call outliving the TTL |
| `cluster/failure-matrix` | Worker crash mid-call: the call fails, the slot returns, the worker's capacity leaves. Relay restart: tickets, reservations, codes and bans are lost; running calls are cut; queued callers see an error or `expired`; workers reconnect by themselves. Control-plane restart: open ScheduleTask streams end and their queue places are released at the relay; granted tickets stay valid until expiry. Network partition between control plane and relay: placements skip that relay within the dial timeout; polls on its reservations return Unavailable until the relay abandons them. | `TestHandler_ADeadBackendIsWorkerLostAndReleased`, `TestTunnel_ADeadTunnelStopsBeingABackend`, `TestScheduleTask_ABlackHoledRelayIsSkippedWithinTheDialTimeout`, `TestGetReservation_AnUnreachableRelayIsNotExpired`, `TestWait_ACancelledWaiterLeavesNothingBehind`. Relay restart: none. |
| `cluster/replay-safe-before-side-effects` | An `UNAVAILABLE` the control plane answers before it has called a relay or written anything — the ban set or the relay registry unreadable, the worker registry unreadable while a ban decision resolves its ids, no enabled relay registered — MUST be marked replay-safe, so a w17 client may send the call again. Every other `UNAVAILABLE` (a relay unreachable or failing after it was dialled, `NO_RELAY` after relays were tried, a sweep that already recorded workers) MUST NOT be, so the client returns it to its caller instead of replaying work a relay may have done. The relay's own servers do not take part: its peers dial without a retry policy. | `TestHandlers_AnUnreadableRegistryIsUnavailable`, `TestHandlers_AnUnreadableBanSetRefusesEveryCall`, `TestDecideWorkers_AStaleIDDecidesNothing`, `TestHandlers_OnlyAnswersBeforeAnySideEffectAreReplaySafe` |
| `cluster/servers-recover-panics` | Every gRPC server the plugin builds by hand — the relay's management, worker-attach and proxy servers, and the worker's server on its tunnel — MUST answer a panic in a handler, an interceptor or the proxy's picker `INTERNAL` (method name only, never the panic value), log it with its stack, and keep serving. These are infrastructure ports, not product surfaces, so they take only the recovery from the w17 server chain: none carries a principal (the control plane is pinned, workers authenticate by the relay's CA, callers by ticket, and the proxy strips gateway-owned metadata), the relay's peers dial without a retry policy so no answer needs marking against replay, and the relay keeps its own drain-then-stop shutdown and its own log rather than the runtime's in-flight tracking and telemetry. | `TestRecoverServerOptions_APanicIsInternalAndTheServerLives`, `TestProxy_APanickingPickerIsInternal`, `TestBaseServerOptions_RecoverAPanic`. A panic on a goroutine a handler starts itself (the proxy's two copy loops) is not covered; those loops only move frames. |

#### Isolation, fairness and backpressure

| id | MUST hold | proof |
|---|---|---|
| `cluster/no-org-dimension` | A pool is shared by every caller its RPCs admit. The plugin MUST NOT be assumed to isolate organizations or orgs: there is no per-organization queue, capacity, worker set or ban. A project that needs isolation activates one pool per isolation boundary, or gates the RPCs. | — (statement of scope) |
| `cluster/fairness` | No single caller MUST be able to occupy a relay's whole queue or keep others waiting without bound. | `TestReserve_OneOwnerHoldsAtMostItsShare`, `TestWaitFor_CountsAgainstTheOwnersShare`, `TestServer_ACallerPastItsShareIsCallerQueueFull`, `TestPlacement_CallerQueueFull` (one caller holds at most `--max-queue-per-caller`, default half the queue) |
| `cluster/backpressure` | Overload MUST surface as queueing with a visible position, and refusal as a reasoned status (`NO_RELAY`, `NO_WORKER`, `RELAY_DRAINING`, `QUEUE_FULL`, `CALLER_QUEUE_FULL`). Memory on the relay MUST stay bounded under any request rate. | Queueing and reasons: `TestWait_PositionUpdatesAsTheQueueShortens`, `TestScheduleTask_EmptyPoolSaysWhatToDo`, `TestTicketPicker_NoWorkerReturnsTheSlot`. Bounded queue: `TestReserve_TheQueueIsBounded`, `TestServer_AFullQueueIsQueueFull`. Bounded per caller: `TestReserve_OneOwnerHoldsAtMostItsShare`, `TestServer_ACallerPastItsShareIsCallerQueueFull`. |

#### Secrets and credentials

| Secret | Held as | ID / proof |
|---|---|---|
| Ticket | 256 random bits, relay memory only, single use, forgotten when redeemed or expired. Travels in the `w17-cluster-ticket` header over TLS to a pinned relay. Typed SECRET in the API. | `cluster/ticket` — `TestClaim_IsSingleUseAndIndiscriminate`, `TestTunnel_ATicketIsSpentOnFirstUse` |
| Reservation handle | 256 random bits plus the relay id and a holder tag; relay memory only, recorded under its owner. Not a bearer: only the caller that reserved collects the grant (`base/reservation-handle-bound`). | `cluster/reservation-handle` — `TestServer_GetReservationUnknownIsExpired`, `TestServer_AReservationAnswersOnlyItsOwner` |
| Registration code | 120 random bits; the relay keeps its SHA-256 in memory; single use; 15 min. Shown once in the admin as a secret action result; the control plane does not store it. | `cluster/regcode` — `TestRedeem_IsSingleUse`, `TestRedeem_ExpiresAndIsIndiscriminate` |
| Control-plane private key | A file on the control plane's machine, named by `client_key_path`; never in the database or the environment. | `cluster/control-plane-key` — `TestRegisterPlugin_RefusesAnUnusableConfiguration` |
| Relay key and worker CA key | Files in the relay's state directory or mounted secrets, owner-only. | `cluster/relay-keys` — `TestLoadOrCreateIdentity_KeyIsNotWorldReadable` |
| Worker key | Generated on the worker, never sent; only a CSR leaves the machine. | `cluster/worker-key` — `TestEnroll_ACodeBuysACertificateForTheWorkersKey`, `TestWorkerCredentials_KeyIsKeptAndForeignCertsRefused` |
| Fingerprints (`Relay.cert_fingerprint`, `Worker.cert_fingerprint`) | Public by design: a fingerprint says which certificate to expect and grants nothing. | — |

#### Enumeration

| id | MUST hold | proof |
|---|---|---|
| `cluster/uniform-refusals` | A spent, expired and invented ticket get one refusal; so do an unknown, abandoned, cancelled, redeemed and expired reservation; so do an unknown, spent and expired registration code. None of these answers reveals whether the value ever existed. | `TestClaim_IsSingleUseAndIndiscriminate`, `TestRedeem_ExpiresAndIsIndiscriminate`, `TestServer_GetReservationUnknownIsExpired` |
| `cluster/reasons-are-stable` | Every refusal a relay or the control plane makes MUST carry `ErrorInfo{domain: "cluster.w17", reason}`. Reason strings are a wire contract and MUST NOT be renamed. | `TestReasonOf_ReadsTheReasonBack`, `TestReasonOf_IgnoresOtherDomainsAndPlainErrors` |

#### Events

| id | MUST hold | proof |
|---|---|---|
| `cluster/no-events` | The plugin emits no events. Relay registration, pin rotation, enable or disable, ban, unban, drain and registration-code issue leave no event and no history beyond the current row. A project that needs an audit trail must add it around the RPCs. | — (gap: decisions and pin rotations are not auditable) |

#### Transactions

There are none. Every mutation is a single statement. `CheckWorkers` writes
one `RecordWorker` per reported worker outside any transaction on purpose: an
aborted sweep keeps what it recorded, and pressing again is the retry.
`BanWorkers`/`UnbanWorkers` change every selected row in one `UPDATE … WHERE
id IN (…)`.

| id | MUST hold | proof |
|---|---|---|
| `cluster/decide-one-statement` | A ban or unban of a selection MUST apply to every selected row or none. | **Unit (mock) only** (`TestWorkerStore_DecideRoutesBanAndUnban`): a live test would ban three ids and assert all three rows changed. |

#### Performance

| id | MUST hold | proof |
|---|---|---|
| `cluster/lookups-indexed` | Every lookup on a request path MUST be served by a key or index: `Relay.id`, `Relay.name`, `Worker.id`, `Worker.cert_fingerprint` (the UPSERT conflict target), and `Worker.state` for the ban set and counts read on every relay-bound call, and `Worker.decided_at` for the ban set's version. | none (schema only: both columns carry `index: true` in `proto/types/models.proto`). |
| `cluster/ban-set-bounded` | The ban set sent on a relay call MUST NOT grow the cost of every call: the complete set MUST travel only to a relay that does not hold its version, and the registry MUST read it again only when its version moved. The set itself keeps every ban (finding 8, decided). | `TestBans_TheSetTravelsOncePerVersion`, `TestBans_ARelayBehindIsSentTheSet`, `TestCachedBans_AnUnchangedVersionDoesNotReadTheSet` |
| `cluster/no-push-into-control-plane` | Nothing MUST dial into the control plane: relays are polled for stats, and workers dial into relays. | By construction (no listener in the control plane's half). |
| `cluster/no-background-sweep` | The control plane MUST NOT run a background sweep (the console may run several replicas); fleet discovery is an operator action. | By construction. |
| `cluster/counts-in-sql` | Counting workers MUST be a `COUNT` in the database, not a list measured in the handler. | none (DQL only) |

#### Configuration that must fail at boot

| id | Condition | Enforced | Proof |
|---|---|---|---|
| `cluster/boot-identity` | Missing or unusable `client_cert_path`/`client_key_path`; a negative `dial_timeout_seconds` | `RegisterPlugin` | `TestRegisterPlugin_RefusesAnUnusableConfiguration` |
| `cluster/boot-relay` | Relay without proxy address, control-plane pin (or one that is not 64 hex characters), identity or CA; conflicting identity sources; malformed `RELAY_*`; poll timeout under twice the interval | relay `serve`, `parseConfig` | `TestServe_RefusesToStartMisconfigured`, `TestParseConfig_RefusesAMalformedVariable` |
| `cluster/boot-no-inert-knob` | A knob the manifest documents MUST have the documented effect, or refuse | — | none (the inert `ticket_ttl_seconds` was removed; the claim window is the relay's `--ticket-ttl`) |
| Defaulted, not refused | `dial_timeout_seconds` of 0 (unset) becomes 5 s | `RegisterPlugin` | `TestRegisterPlugin_DialTimeoutDefaults` |

---

### How to prove it — live-only coverage

A unit test against a fake store cannot prove the invariants below. An example
project's end-to-end suite should cover them, against a real database, the
real gateway, the real relay binary and a real worker.

**What the example needs.**

- **The relay image**, built from the plugin directory with
  `cluster/sandboxes/relay/Dockerfile` and wired as the `clusterrelay`
  sandbox. It refuses to start until `RELAY_CONTROL_PLANE_FINGERPRINT` is set,
  so the example's setup must mint the control plane's identity first
  (`relay mint --dir … --name control-plane`), point `client_cert_path` /
  `client_key_path` at it, set the relay's pin to its fingerprint, and then
  register the relay row with the fingerprint the relay prints at startup. The
  sandbox keeps its identity and CA inside the container, so a recreated relay
  needs a new row edit and re-enrolled workers.
- **A worker image.** The plugin ships no worker. The example must build a
  small worker on `lib/workerconn` (for example an echo service that also
  reports a configurable readiness and slot count) and start two or more of
  them, enrolled with registration codes issued through the admin action, or
  issued directly with `relay issue-worker` against the relay's CA.
- **A second relay**, to cover placement spread, fall-through and drain.
- **A caller** that holds the ScheduleTask stream, and one that uses the
  reservation RPCs, each dialling the granted address with the ticket header
  and pinning the granted fingerprint.

**What the suite must show.**

1. **Database constraints and conditional writes:** a relay `url` with a
   scheme or a zone and a fingerprint with colons are refused by the CHECK
   when written around the request validation (`base/relay-row-validated`);
   two live relays with one name are refused and an ended one's name is free
   again (`base/relay-name-unique`); a relay ended while a sweep runs files
   none of its workers (`base/worker-filed-under-live-relay`); a banned
   worker stays banned, with its original claims, after another sweep
   (`base/record-keeps-decision`); two concurrent sweeps create one row per
   worker and their `discovered` counts add up (`base/sweep-counts-honest`); a
   ban of a selection changes every selected row (`cluster/decide-one-statement`).
2. **Ticket and slot semantics end to end:** a ticket works once and the
   replay is refused with `TICKET_NOT_REDEEMABLE`; a ticket not used within
   `--ticket-ttl` is refused and its slot goes to the next waiter; a call that
   runs longer than the TTL is not cut (`cluster/time-to-claim-not-time-to-run`);
   with capacity N, the (N+1)th caller is queued and granted when one call ends.
3. **Reservations:** a polled reservation is granted, a stopped poller is
   abandoned within `--poll-timeout`, the claim window starts at the first
   returned grant, a handle polled through a second console replica routes to
   the right relay, and a second principal polling or cancelling the first
   one's handle, as handed out or re-tagged, reads it as expired and leaves
   the place.
4. **Bans:** after a ban in the admin, the next placement stops work reaching
   the worker, its attach stream ends with `WORKER_BANNED`, it cannot renew,
   and a new tunnel from it is refused. Expected red until finding 4 is fixed:
   its existing tunnel is closed. A relay restarted (with
   `--identity-dir`) with no placement since does not let the banned key
   renew; a disabled relay does not either.
5. **Failure matrix:** kill a worker mid-call (the caller gets an error, the
   slot and the worker's capacity return); restart a relay (outstanding
   tickets and reservations are refused or `expired`, workers reattach, the
   ban set is restored by the next placement before any work is placed);
   black-hole one relay (placements succeed on the other within
   `dial_timeout_seconds`); restart the control plane during a ScheduleTask
   stream (the relay's queue place is released).
6. **Drain:** drain a relay from the admin while a call runs and a caller is
   queued; the queued caller is re-placed on the other relay, the running call
   finishes, new placements avoid the drained relay; SIGTERM on a relay with a
   running call waits for it within `--drain-timeout`.
7. **Pins:** a relay row with a wrong fingerprint is never used and its
   `last_error` names the mismatch; a control plane with another identity is
   refused by the relay; a worker pointed at an impostor relay refuses it.
8. **Capacity truth:** a worker announcing DRAINING contributes nothing and
   keeps its running call; a relay with no ready worker grants nothing. A
   worker announcing an absurd slot count is admitted with, and credited
   only, `--max-worker-slots`.
9. **Two activations:** `codegen` and `browser` pools in one project keep
   separate registries, placements and bans
   (`interaction/activation-activation-isolation`).
10. **ACL:** a caller allowed only to place work cannot issue registration
    codes, drain relays, ban workers or edit relays
    (`interaction/gateway-acl-only-gate`).
11. **Cost:** with K relays registered, measure database writes and TLS
    handshakes per placement and per poll; the expected figures are no
    write waited for and no handshake per placement or poll once each relay's
    connection is up, at most one observed-state write per relay per 30 s,
    and the ban set sent once per version per relay (findings 7 and 8).
12. **Deploy:** a swarm deploy registers `local` with the minted fingerprint,
    a re-mint updates it, and removing the relay from the environment ends
    the row, which stays (`interaction/deploy-registers-local`).

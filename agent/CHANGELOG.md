# agent — changelog

## 0.3.2

### Requires the SDK from v0.3.3 again

0.3.1 required SDK v0.3.5, a release that changed only the TypeScript SDK, so
a project still pinned to v0.3.4 was refused this plugin ("sdk/go pin predates
this client"). The plugin requires v0.3.3, the oldest SDK whose Go module is
the one it is built against.

## 0.3.1

### PDF documents for the model in Complete and CompleteStream

A user message can give the model PDF documents: `Message.documents`. A
`Document` is `data` (at most 20 MiB) with an optional `filename` the model is
shown (its path dropped; `document-<n>.pdf` when empty). A PDF with text, a
scanned PDF and a photographed page saved as a PDF all work: the model gets
the file, not extracted text. The plugin checks what the bytes are (a `%PDF-`
header in the first 1024 bytes), not what `media_type` says, and refuses a
`media_type` other than `application/pdf`. A message holds at most 50
documents, and the images and documents of one request together at most
50 MiB.

They travel to the provider after the message's images as `input_file` parts
of the Responses API. Their tokens are counted in `ModelUsage.input_tokens`,
so usage rows, scope limits and labels apply unchanged. `RunAgent` takes no
documents, and neither does an assistant message: both are refused
`INVALID_ARGUMENT`. The images of a request now count toward its 50 MiB too.

## 0.3.0

### The release of the 0.3 line

The release of the 0.3 line, with no change since 0.3.0-rc.3. It requires the SDK
v0.3.0 and w17 0.3.0: a project on the line's release candidates moves with
`w17ctl codegen-version v0.3` and `w17ctl sdk update --version v0.3.0`.

## 0.3.0-rc.3

### Settings say what they accept

Each setting in `env:` now has a type beyond string, int and bool. Examples: one of a few choices, a URL of given schemes, a list of hosts, a duration in seconds or hours, an age public key, a currency code, a file path. On the 0.3 codegen line, `w17ctl secrets list --check` and `secrets fetch` refuse a value its type refuses before a deploy, naming the setting and the environment, and the binary refuses it at boot. Values that were accepted before keep working: a duration stays a number in its unit, and no bound was added that the plugin did not already enforce. Needs platform 1.22 and SDK v0.3.

### Typed configuration (needs the w17 0.3 SDK)

The settings say what a value must be (platform 1.22, SDK v0.3): `provider`
is an enum (`azure_openai`), `endpoint` a URL, and `text_filter_timeout_seconds`
and `request_timeout_seconds` ints in seconds. `w17ctl secrets list --check`
and `secrets fetch` refuse a value its type refuses, and the binary refuses it
at boot, naming the variable; `provider` now matches exactly (it was read
case-insensitively). The plugin now needs the w17 0.3 SDK and codegen
(`requires_sdk v0.3.0-rc.3`, `requires_w17 >=1.22`).

## 0.3.0-rc.2

### Requires the 0.3 SDK

`requires_sdk` names the SDK release of the 0.3 line. 0.3.0-rc.1 still named
v0.1.0-rc.24, so `w17ctl plugin dev` pinned an engine of another line.

## 0.3.0-rc.1

### Images for vision models in Complete and CompleteStream

A user message can show the model pictures: `Message.images`. Each `Image` is
either `data` with its `media_type` (JPEG, PNG, WebP, GIF; at most 20 MiB) or
an https `url` that the model provider fetches. The plugin never fetches it.
`detail` asks for `LOW` (cheaper, enough to classify a picture) or `HIGH`.
A message holds at most 50 images.

The images' tokens are counted in `ModelUsage.input_tokens` like the text's,
so usage rows, scope limits and labels apply unchanged, and
`RESPONSE_FORMAT_JSON_OBJECT` works with them. `RunAgent` takes no images, and
neither does an assistant message: both are refused `INVALID_ARGUMENT`.

### golang.org/x/net 0.64.0

The plugin builds with golang.org/x/net 0.64.0 (and the golang.org/x
modules it needs), which fixes GO-2026-7051: excessive CPU use in IDNA
processing on an outgoing HTTP request.

## 0.2.0

### The release for the w17 0.2 line

The same plugin as 0.1.1, released on the line of w17 0.2, so a project on
0.2 installs a 0.2 version. Nothing changed since 0.1.1: it still works with
w17 0.1 and 0.2, and a project on 0.1 can stay on 0.1.1.

## 0.1.1

### A spent tool budget ends a run with an answer, and a failing provider falls back to another model

**Tool budget.** When a RunAgent round would go over `Limits.max_tool_calls`, none of its calls run, as before. The run no longer fails with `ResourceExhausted`: each call is answered to the model as not run, the model gets one more turn without tools, and its answer comes back as `Finished` with status INCOMPLETE and the new reason `TOOL_BUDGET_EXHAUSTED`.

**Fallbacks.** `ModelSpec.fallbacks` lists models to try, in order, when a call fails at the provider: rate-limited (429), failing (5xx, or a response marked `server_error` / `rate_limit_exceeded`), or unreachable. A request the provider refused is not retried, and neither is the caller's own timeout. Complete retries in place. CompleteStream and RunAgent first send a new `Restart{attempt, reason, model}` event: everything streamed by the failed attempt is void, and the answer leaves it out. RunAgent stays on the fallback for the rest of the run. Every attempt is recorded as a call under its own model. A fallback's own `fallbacks` are refused.

### The manifest names the SDK its handlers need

`plugin.yaml` now declares `requires_sdk: v0.1.0-rc.24`, the sdk/go version the
plugin's Go handlers are built against. A project whose sdk/go pin is older
is told at codegen to move it; a console refuses to sign a release of a
plugin with Go handlers that does not say this.

## 0.1.0

### Built with Go 1.27

The plugin's modules now declare `go 1.27.0`, and any sandbox image it ships
builds on `golang:1.27-alpine`. A project that vendors it needs Go 1.27 or newer, which
w17 0.1.0 generates for and builds with.

### Licensed under MIT

The plugin's manifest names MIT, the license of the repository (it named
Apache-2.0 before; the repository had no license file).

## 0.1.0-rc.8

### Calls to tool names the model invented no longer spend `max_tool_calls`

`RunAgent` reserved a round's tool-call budget for every call the model made, including calls to names the caller never declared, which are answered "there is no tool named …" without running. A model that emitted many hallucinated calls in one round ended the run `ResourceExhausted` although no tool ran, the real calls in that round were not applied, and the model never heard its correction. Only calls to declared tools count now.

### Organization, not tenant

- The documentation, comments and tests say organization where they said tenant. No
  behaviour changes.

### A NULL rate no longer makes a call that did not use that kind unpriced

`GetScopeSpend` and `GetLabelSpend` price each kind of token (fresh input, cached
input, output) only when the call used it. A price that leaves a kind's rate empty —
a model with no cache, say — used to make every call of that model unpriced, so
every call of a scope with a spend cap was refused ("price the model"). Such calls
are now priced; a call that did use the unpriced kind stays unpriced, and a capped
scope still refuses it. Regenerate the storage from this release to pick it up.

### A `text_filter` hook that returns no response is skipped

A project filter bound to the `text_filter` hook that returned no response and no error (an early return on a path it did not mean to take) replaced the final answer with the empty string, silently. It is now skipped and logged like a filter that failed, and the answer goes on with the text as it stood. An explicit empty text is still the filter's answer.

### The usage tables reference each other through foreign keys

`Usage.scope_id` and `model_id`, `ModelPrice.model_id`, `ScopeLimit.scope_id`, `UsageLabel.usage_id` and `label_id` (feature `usage_persistence`) now carry a foreign key to the interned row they name (`fk: "@module.<Model>"`, expanded to the activation's own table), `ON DELETE RESTRICT` (`deletion_rule: BLOCK`). A price or a limit recorded for an id that was never interned is refused (`InvalidArgument`, "referenced record does not exist") instead of stored.

Before you deploy it, apply with `migrate apply --checks` (or `W17_MIGRATE_CHECKS=1`): a database holding a row the keys refuse then refuses the migration by the check's name before any of it runs. Each check is `SELECT count(*) FROM <child> WHERE <col> NOT IN (SELECT id FROM <parent>)`.

## 0.1.0-rc.7

### Usage counts clamp instead of wrapping, limits answer deterministically, logs keep the caller's text out

- `ModelUsage` token counts past 2^31 − 1 clamp at the bound instead of wrapping into a negative or small number. The persisted row keeps 64 bits.
- `GetScopeLimit` answers the limit set last when two share a scope, window and `valid_from`, instead of either one.
- The usage writer's failure log lines carry the counts and the kind of failure (the gRPC code), never the database error's text, which can quote a scope or label.

## 0.1.0-rc.6

### The final text can be cleaned

- **Two filters for the answer a caller keeps** — `CompleteResp.text` and `Finished.text`; the deltas stay the model's own, so a stream is as fast as before and a caller swaps the streamed text for the clean one at the end. Both are off unless the activation switches them on:
  - `final_text_scripts` drops letters of every Unicode script the activation does not allow: `<DOMAIN>_AGENT_ALLOWED_SCRIPTS`, comma-separated Go script names, default `Latin`. A Thai token a model leaked into a Czech sentence goes; diacritics, digits, punctuation and emoji stay. An unknown script name refuses the boot.
  - `final_text_invisible` drops control and invisible characters: zero-width spaces, the byte-order mark, bidi overrides, U+FFFD. The zero-width joiner (emoji) stays.
- **A call has its say** with `FinalText` on `CompleteReq` and `RunAgentReq.Start`: `allowed_scripts` for an answer in another language, `raw` for none. A name the filter cannot use is refused before the model is called.
- `Finished.text` is no longer always exactly the deltas: with a filter on it is the cleaned text. Without one nothing changes: the same activation, the same env variables, no migration.

### `src/gen` is generated, not shipped

- **Needs w17ctl v0.1.0-rc.75 or newer.** The release no longer carries `src/gen` (the pb, the `EnvConfig` / `ClientSet` / `HandlerRegistry` contract and the feature constants). A consumer's staging generates all of it for each activation from `plugin.yaml` and the protos, and w17ctl does that from rc.75 on. An older w17ctl expects the release to carry the contract; upgrade it before you take this release.
- Nothing in your project changes: the same activation, the same env variables, the same configuration, no migration.

### Built on SDK go/v0.1.0-rc.24

- **The plugin's module requires `github.com/wandering-compiler/sdk/go` v0.1.0-rc.24.** A w17ctl that knows the request data annotations (`gdpr`, `sensitive`) generates a redaction plan next to every pb file of the plugin's `src/gen`, and that plan imports the SDK's `lib/redact`, which rc.24 is the first to have. The plugin's own code does not change.
- Nothing in your project changes: the same activation, the same env variables, no migration. Your project's own `go.mod` moves to rc.24 with the same w17ctl.

### Your own final-text filters

- **The `text_filter` hook** runs business methods of your domain on the final text, after the built-in `final_text_*` filters, in the order the activation binds them: `hooks: [ { slot: "text_filter", methods: [ "filters.Filters.Clean" ] } ]`. A method takes `TextFilterReq` (the text, the plugin method, the model, the usage scope and labels) and returns `TextFilterResp` (the text that replaces it), as the activation stages them. The deltas are never filtered.
- **A filter that fails or does not answer in time is skipped and logged** (its gRPC code, never the text): the answer still reaches the caller. `<DOMAIN>_AGENT_TEXT_FILTER_TIMEOUT_SECONDS` (default 5) bounds each. `FinalText.raw` skips them too.
- **Needs platform 1.14** (`requires_w17: ">=1.14"`): a console that knows plugin hooks. An activation that binds no hook behaves exactly as before.

### Spending limits hold

- **Every limit window is enforced.** `SetScopeLimit` accepted `DAY` and `TOTAL` limits and only `MONTH` was ever checked. Each window now counts its own spend: from the start of the UTC day, the start of the UTC month, or all time. The first window over its limit refuses.
- **Unpriced calls refuse under a limit.** Calls on a model with no price contributed nothing, so a capped scope on unpriced models was never refused. A scope with a limit and unpriced calls that spent tokens in a window is now refused with a reason that names the fix: price the model from before those calls, or lift the limit. A price reaches only calls made after its `valid_from`, so a price added today does not lift the refusal for calls already made: the window has to end, or the price has to be backdated — and a `TOTAL` window never ends. A failed call that spent nothing (a model name the provider does not know) does not count. A scope with no limit is unaffected.
- **A scope or label too long to record is refused up front.** `usage_scope` over 128 characters, a label key over 64, a label value over 256, or any of them containing a NUL character (which PostgreSQL cannot store) is refused with `InvalidArgument` before the model is called, in every activation. Before, it was served, never capped, and lost at flush.
- **A missing limiter refuses the boot.** With `usage_persistence` on, a client set without `UsageQuery` or `UsageMutation` used to install the allow-all limiter silently. `RegisterPlugin` now fails, as it already did for a missing usage sink.
- The over-limit reason no longer says "for the current month", since any window can refuse.

### RunAgent keeps its contract

- **`Limits.tool_timeout_seconds` works.** It was ignored, so a caller that never answered a `ToolCall` held the run open. A tool past it now fails alone: the model reads that it did not answer in time, the activity ends as failed, and the run goes on. For a mutating tool the model is told the outcome is unknown, because the caller may still apply it. A late result is dropped. Zero (the default) means no per-tool bound.
- **`Activity` shows the declared `ToolSpec.activity`** (the tool's name when it has none). Its `activity_id` is the `call_id` of the `ToolCall` it brackets. A tool name the model invented gets no `Activity`; the model is still told there is no such tool.
- **`Finished.text` is every delta shown,** across all turns. It used to hold only the last turn's text, so text streamed beside tool calls was missing.
- **The last turn applies nothing.** It offers no tools. Calls a provider returns on it anyway are no longer run, and the run ends with the turn limit as before.
- **A `params_schema` that is not a JSON object is refused before the first turn.** It used to be replaced by `{"type":"object"}`, offering the tool with no argument contract.

### Usage, streams and the endpoint

- **`RunAgent` writes one usage row per turn it sent,** as the contract on `RunAgentReq.Start` always said. It wrote one row per run carrying the sum, so counting rows under-counted calls and the whole run was priced at the price in force when it started. Each row now carries its own turn's tokens, outcome and start time: a turn that finished is OK even if the run failed later. A run that sent nothing writes no row. `Finished.usage` is still the run's total.
- **`Complete` answers a caller that left with the caller's own code.** When the caller cancels or its deadline passes, the call ends `Canceled` or `DeadlineExceeded`, as `CompleteStream` and `RunAgent` already did. It used to answer `Unavailable` and log a model failure. What was spent is still recorded. A call whose context had already ended when it arrived, on `Complete` or `CompleteStream`, sends nothing and writes no usage row, as `RunAgent` does; it used to write a FAILED, unmeasured row for a call that cost nothing.
- **The stream output ceiling follows the token budget.** The streaming paths stopped any answer, or tool-call arguments, past 20 000 bytes, whatever `max_tokens` said, so an answer `Complete` returned in full failed half way on `CompleteStream`. The ceiling is now 8 bytes per budgeted token, never below 20 000 bytes. A call with no budget (`max_tokens < 0`) keeps 20 000 bytes. `ModelSpec.max_tokens` states it.
- **Spend is rounded once per group, not per row.** `GetScopeSpend` and `GetLabelSpend` rounded every usage row to whole minor units before summing, so a row worth under half a minor unit counted as nothing, toward the cap as well. With a row per turn that would let a run of many small turns price at zero. Each row is now priced exactly and the sum rounded once.
- **A plain-`http` endpoint is refused at boot** unless its host is loopback. Every request carries the API key, which plain http sends in clear text. An endpoint that is not an absolute URL is refused too.

## 0.1.0-rc.5

Dependencies only: `golang.org/x/net` v0.60.0, which fixes GO-2026-6617, GO-2026-6612, GO-2026-6611, GO-2026-6610 and GO-2026-6603, together with `golang.org/x/sync`, `x/crypto`, `x/sys` and `x/text`. Nothing in the plugin's behaviour changes. Take it with `w17ctl plugin update agent`.

## 0.1.0-rc.4

### Module path

The Go module path changed from `github.com/wandering-compiler/platform/plugins/<name>` to `github.com/wandering-compiler/plugins/<name>`, matching the repository the plugin now lives in.

- Generated code needs nothing. `w17ctl plugin update` re-vendors the plugin, and codegen rewrites the imports from the manifest's `go_module`.
- A generated `go.mod` may keep a `replace` line for the old path beside the new one. It is harmless, and you may delete it.
- Hand-written code that imports the plugin's packages directly (a `lib/…` package, say) must change its import paths. It must also change any `replace` directive in its own `go.mod` that names the old module path.

### Billing and usage
- **A tool-calling run now bills every turn.** Before, it billed only its last turn, and a failed run billed nothing. A failed run now carries what it spent and is billed for it.
- **`measured` means every turn sent to the provider reported its usage.** A run that sent nothing is measured, at zero tokens.
- **A response the provider marks `failed` is a failure** (Unavailable, naming the provider's code), not an answer.
- **One bad usage event no longer drops the rest of its batch.** A row that landed with a missing label counts as written.

### Limits
- **A limit's currency is compared with the spend's currency.** A mismatch is refused, not compared blindly.
- **A transient database error no longer switches a scope's cap off.** Only "no limit" is cached.
- **A blank scope is uncapped.**
- **The limiter's caches are bounded.** They keep two generations, so hot keys survive.

### Streams and errors
- **`request_timeout_seconds` bounds the whole call**, not each SDK retry.
- **A caller hanging up or timing out is not reported as a model failure.**
- **A failure on our own side keeps its own status**: a message that is too large stays ResourceExhausted.
- **A provider transport error is returned as Unavailable.** Its URL is never shown to the caller, and it is logged.
- **A duplicated tool result can no longer block a run.**
- **A run cancelled during a tool wait ends.**
- **A half-close while a tool result is still owed is FailedPrecondition.**
- **The JSON_OBJECT response format applies without a ModelSpec.**
- **A malformed tool list is refused up front.**

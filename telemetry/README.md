# telemetry plugin

The domain's system events as telemetry. w17 records every call a binary
serves as one system event and distributes them to the domain's subscriber;
this plugin is the exporter that turns them into what a tracing and metrics
backend reads:

- **traces** — one OTLP span per call (a SERVER span) and per outbound call
  (a CLIENT span), with the event's own trace, span and parent ids, so the
  calls of one request, recorded by several nodes, are one trace; pushed over
  OTLP/HTTP protobuf to `<endpoint>/v1/traces`;
- **metrics** — every process's in-process metrics (the snapshots each one
  records), plus the call durations derived from the calls
  (`rpc.server.call.duration`, `http.server.request.duration`), pushed over
  OTLP/HTTP to `<endpoint>/v1/metrics` every `interval`, cumulative;
- **`/metrics`** — the same metrics in the Prometheus text format, on the
  bundle's exporter listener (`<PREFIX>_METRICS_PORT`, 9464 by default), off
  the gRPC and gateway ports.

What leaves: ids, names, timing, codes, the route template, the HTTP method
and status, the client address and user agent, the request id, the origin,
message counts and an outbound call's peer, template, host, status, attempts
and notes. Never a URL path, a request or response body, or the call's
metadata: the exporter declares it reads neither, so the subscriber does not
even decode them for it.

**No OpenTelemetry in the binary.** The plugin encodes OTLP with the
protocol's wire messages (`go.opentelemetry.io/proto/otlp`) and sends it with
`net/http`. It links no OpenTelemetry API or SDK, no contrib instrumentation
and no Prometheus client, and installs no global hook — no tracer or meter
provider, no propagator, no HTTP or gRPC wrapper. It is the one plugin
allowed to link the OTLP messages (the repository's lint refuses them
anywhere else).

## Activating it

Install it, then name it in `(w17.domain).plugins` of each domain whose
calls should be exported (the domain's storage tier hosts its subscriber,
and the exporter runs there — or in a composed single binary that folds it):

```proto
plugins: [
  { name: "telemetry" registered_as: "telemetry" }
]
```

and point it at a collector, if the bundle's environment does not already:

```
<DOMAIN>_TELEMETRY_ENDPOINT=otel-collector:4318
```

Without an activation nothing is exported: since w17 0.4 the SDK no longer
carries a telemetry consumer that codegen wires on its own.

**Moving from the SDK's consumer.** A project generated with w17 0.3 had its
storage bundle export telemetry by itself (`sdk lib/sysevents/telemetry`,
wired by codegen). From the codegen that knows exporters, that consumer is
gone: install and activate this plugin in the same domains to keep the
export. The variables the bundle already sets keep working — with `endpoint`
empty the plugin reads `OTEL_EXPORTER_OTLP_*` and `W17_OTEL_ENDPOINT` /
`W17_OTEL_TLS` exactly as the consumer did — and `/metrics` stays on the same
listener and port, so scrape configurations need no change. The spans and
metrics are the same, under the same instrumentation scope.

## Settings

| env (`<DOMAIN>_TELEMETRY_…`) | default | |
|---|---|---|
| `ENDPOINT` | — | OTLP/HTTP base URL or host:port; empty: `OTEL_EXPORTER_OTLP_*`, then `W17_OTEL_ENDPOINT` |
| `TLS` | false | a host:port endpoint is https |
| `HEADERS` (secret) | — | `k=v,k2=v2`, laid over `OTEL_EXPORTER_OTLP_HEADERS` |
| `INTERVAL` | 60s | metrics push interval (or `OTEL_METRIC_EXPORT_INTERVAL`) |
| `TIMEOUT` | 10s | one export's bound (or `OTEL_EXPORTER_OTLP_TIMEOUT`) |
| `COMPRESSION` | gzip | gzip or none (or `OTEL_EXPORTER_OTLP_COMPRESSION`) |
| `SAMPLE_THRESHOLD` | 50 | requests per second per gateway instance above which traces are sampled; 0 never |
| `SAMPLE_RATIO` | — | a fixed probability instead of the automatic one |
| `SLOW_THRESHOLD` | 1s | a call this slow keeps its trace |
| `HOLD` | 5s | how long a trace's spans wait for its gateway call |

`OTEL_TRACES_EXPORTER=none` / `OTEL_METRICS_EXPORTER=none` still switch a
signal off. A setting that does not parse stops the bundle at boot.

## Sampling

Off in effect: below `sample_threshold` requests per second per gateway
instance, every trace is exported. Above it:

- **Once per trace, by its gateway call.** A trace is decided when its root —
  the gateway call the request entered by — arrives. The root ends after the
  calls it made, so it arrives last; the trace's other spans wait for it (at
  most `hold`). A trace is exported whole or not at all.
- **About the threshold's rate.** The probability is `threshold / rate`,
  where `rate` is the rate of that gateway instance's requests over the last
  ten seconds; `sample_ratio` fixes it instead.
- **Consistent.** The decision is OpenTelemetry's consistent probability
  sampling on the trace id, and a kept span of a sampled trace carries the
  trace state `ot=th:<threshold>`: a backend deriving metrics from spans
  scales them back to the true rate.
- **Errors and slow calls are always kept.** A trace with a server error (or
  a failed outbound call) or a call slower than `slow_threshold` is exported
  whole when that span arrives before or with the gateway call. One that
  arrives after its trace was dropped is exported alone — the rest of the
  trace is gone. A trace kept for an error carries no `ot=th`: it was kept
  whatever the probability, and a backend must count it once.
- **Late spans of a forgotten trace.** Decisions are remembered for the last
  65536 traces; a span arriving after that is decided afresh with the
  probability of the moment — the same decision while the probability is
  the same.
- **The metrics are exact.** Sampling decides which spans are sent, nothing
  else: every call reaches the exporter and is counted in the derived
  durations.
- **Marketing and audit are never sampled.** They are other exporters (the
  marketing plugin, an audit sink); this sampling is the telemetry
  exporter's own.

Replicas: whole-or-absent holds for one subscriber replica (the default, and
a composed single binary) and whenever nothing is sampled. With several
subscriber replicas, a trace whose spans reach different replicas is decided
consistently only while the replicas see the same probability, and an error
keeps only the share of the replica that saw it.

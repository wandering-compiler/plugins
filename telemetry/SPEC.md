# telemetry plugin — specification

The domain's system events as OTLP traces and metrics and a Prometheus
endpoint: one exporter of the system-events distribution (sdk
`lib/sysevents/exporter`), registered from plugin.yaml `exporters`. It owns
no table and serves no method; it has no feature.

## Surface

- **Adds.** The exporter `telemetry`: every event (calls of every node,
  outbound calls, metrics snapshots), no bodies, no metadata, the Drop
  pressure; the endpoint `/metrics` on the bundle's exporter listener.
- **Settings.** `endpoint`, `tls`, `headers` (secret), `interval`, `timeout`,
  `compression`, `sample_threshold`, `sample_ratio`, `slow_threshold`, `hold`
  (README "Settings").
- **Links.** `go.opentelemetry.io/proto/otlp` (wire messages) and `net/http`;
  never the OpenTelemetry API or SDK, contrib or the Prometheus client.

## Invariants

| id | invariant | category | proof |
|---|---|---|---|
| `telemetry/otlp-export` | Each call or outbound event MUST become one OTLP span with the event's trace, span and parent ids, kind, name, status and semantic-convention attributes, under a resource per process and node; the metrics MUST be each process's latest snapshot under its own resource and the derived durations per service, cumulative. | Behaviour | `TestTraces_OTLPExport`, `TestMetrics_OTLPExport` |
| `telemetry/nothing-private-leaves` | A span MUST NOT carry a URL path, a body, the referrer or the call's metadata; the exporter MUST declare no bodies and no metadata. | Security | `TestTraces_OTLPExport`, `TestDrop_SlowReceiver` |
| `telemetry/no-global-otel` | The plugin MUST NOT link the OpenTelemetry API or SDK, contrib instrumentation or the Prometheus client, and MUST NOT install any global hook; only it MAY link the OTLP wire messages. | Security | `tools/golangci.yml` depguard (`otel-free`, `otlp-only-in-telemetry`) |
| `telemetry/redelivery` | A redelivered batch MUST NOT be exported or counted again (dedup on trace and span id; cumulative snapshots, the latest per process wins). | Consistency & concurrency | `TestTraces_DuplicateBatchIsSkipped`, `TestMetrics_MergeAndPrometheusGolden` |
| `telemetry/never-slows-others` | The exporter MUST declare the Drop pressure and MUST NOT wait on its receiver in Export; a full span buffer drops (counted). | Failure & configuration | `TestDrop_SlowReceiver` |
| `telemetry/retries` | An export MUST be retried with backoff on a transport failure, 429 or 5xx (honouring Retry-After) up to its attempts, then given up and counted. | Failure & configuration | `TestExport_RetriesThenGivesUp` |
| `telemetry/prometheus` | `/metrics` MUST render every series held in the Prometheus text format: counters and histograms summed over a service's instances, gauges per instance, the derived durations per service. | Behaviour | `TestMetrics_MergeAndPrometheusGolden`, `TestRegister` |
| `telemetry/metrics-exact` | The derived durations MUST count every call event received, by its weight, whatever sampling decides. | Behaviour | `TestMetrics_DerivedDurationsCountTheWeight`, `TestSampling_MetricsCountEveryCall` |
| `telemetry/sampling-off-below-threshold` | Below `sample_threshold` per gateway instance every span MUST be exported, none held. | Behaviour | `TestSampling_BelowTheThresholdEverythingIsKeptAtOnce` |
| `telemetry/sampling-whole-trace` | Above it a trace MUST be decided once, by its root, with OpenTelemetry's consistent probability rule on the trace id and p = threshold / rate (or `sample_ratio`), exported whole or not at all, about the threshold's rate of traces kept; a span of a trace its probability alone kept with p < 1 MUST carry `ot=th:<T>`, and no span kept whatever p says (a forced trace, a late error or slow call) MAY carry it, so the spans' 1/p weights estimate the true number of calls. | Behaviour | `TestThreshold`, `TestSampling_AboveTheThresholdKeepsAboutTheThresholdWholeTraces`, `TestSampling_FixedRatio`, `TestSampling_SpanWeightsEstimateTheCalls` |
| `telemetry/sampling-keeps-failures` | A trace with a server error, a failed outbound call or a call of at least `slow_threshold` arriving before or with its root MUST be exported whole; such a span arriving after its trace was dropped MUST be exported alone. | Behaviour | `TestSampling_ErrorsAndSlowCallsKeepTheTrace` |
| `telemetry/sampling-no-root` | A trace whose root does not arrive within `hold` MUST be decided by the same rule with the lowest p among the instances seen recently; a full hold buffer MUST decide its oldest trace (by first held, in constant time); the drain MUST decide every held trace. | Failure & configuration | `TestSampling_NoRootIsDecidedAfterTheHold`, `TestSampling_HoldEvictsInFirstSeenOrder` |
| `telemetry/settings` | The plugin's settings MUST be laid over the standard OTLP environment and `W17_OTEL_ENDPOINT` (which alone MUST keep exporting); a setting that does not parse MUST refuse the boot. | Failure & configuration | `TestOptionsOf`, `TestOptionsFromEnv`, `TestRegister` |

## Known limits

- A decision is remembered for the last 65536 traces. An event of a trace
  arriving after its decision was forgotten is decided afresh by the same
  rule on the trace id, with the probability of that moment: it agrees with
  the first decision when the probability is the same; a lower one can only
  miss a span of a kept trace, a higher one only export a span of a dropped
  trace alone.

- With several subscriber replicas, a trace whose events reach different
  replicas is whole only while the replicas' probabilities agree; a forced
  keep keeps the share of the replica that saw the failure.
- Two replicas holding snapshots of one process both report it on `/metrics`
  until the older is evicted (`StaleAfter`, a day): scrape one replica, or
  know that a sum counts it twice meanwhile.
- Jaeger all-in-one (the dev backend) does not ingest OTLP metrics: those
  exports fail, counted; Prometheus reads `/metrics`.

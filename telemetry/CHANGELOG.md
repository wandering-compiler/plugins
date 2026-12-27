# telemetry — changelog

## 0.3.0

### The release of the 0.3 line

The release of the 0.3 line, with no change since 0.3.0-rc.1. It requires the SDK
v0.3.0 and w17 0.3.0: a project on the line's release candidates moves with
`w17ctl codegen-version v0.3` and `w17ctl sdk update --version v0.3.0`.

## 0.3.0-rc.1

### The telemetry exporter, as a plugin

The domain's system events as OTLP traces and metrics and a Prometheus
`/metrics` endpoint — what the SDK's telemetry consumer did, which codegen
wired into every 0.3 storage bundle and which the SDK no longer carries.
Activate the plugin in a domain to export its calls; the variables a bundle
already sets (`OTEL_EXPORTER_OTLP_*`, `W17_OTEL_ENDPOINT`) keep working and
`/metrics` stays on the same port. New: traces are sampled per trace above
`sample_threshold` requests per second per gateway instance (50 by default;
below it every trace is exported), whole or not at all, failures and slow
calls always kept, the derived metrics exact. No OpenTelemetry SDK is linked
and no global hook installed.

### Typed configuration

`compression` is an enum (gzip, none) and `sample_threshold` an int of at
least 0: `w17ctl secrets list --check` and `secrets fetch` refuse a value its
type refuses, and the binary refuses it at boot, naming the variable.
`compression` now matches exactly (it was read case-insensitively).

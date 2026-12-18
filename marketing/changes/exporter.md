### The plugin is a system-events exporter

The marketing records reach the plugin as an exporter of the domain's system
events (plugin.yaml `exporters`, sdk `lib/sysevents/exporter`) instead of a
request consumer of the deprecated `lib/eventlog` adapter. Brevo receives
exactly what it did — the same records, events, attributes and contacts, a
test runs one recorded batch through both paths and compares every call.
The exporter declares that it reads the caller's metadata and no request or
response body, so with `sources` naming inner calls the storage and business
tiers no longer record bodies for it. It needs a platform that knows
`exporters` (`requires_w17: ">=1.23"`) and an SDK with the exporter contract.

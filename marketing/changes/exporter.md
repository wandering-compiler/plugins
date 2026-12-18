### The plugin can read the system events as an exporter (system_events)

With the new `system_events` feature the marketing records reach the plugin
as an exporter of the domain's system events (plugin.yaml `exporters`, sdk
`lib/sysevents/exporter`) instead of a request consumer of the deprecated
`lib/eventlog` adapter. Brevo receives exactly what it did — the same records,
events, attributes and contacts; a test runs one recorded batch through both
paths and compares every call. The exporter declares that it reads the
caller's metadata and no request or response body, so with `sources` naming
inner calls the storage and business tiers no longer record bodies for it.
The feature needs a project generated with w17 0.3 or later and an SDK with
the exporter contract; without it (the default) the plugin keeps the request
consumer, which every project generation runs. The manifest asks for a
platform that knows `exporters` (`requires_w17: ">=1.23"`).

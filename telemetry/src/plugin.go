// Package telemetry is the plugin's root package — the entry point
// RegisterPlugin(*gen.EnvConfig, gen.HandlerRegistry, gen.ClientSet) the
// bundle invokes once per activation.
//
// The plugin is one system-events exporter (plugin.yaml exporters): the
// domain's calls as OTLP traces, the processes' metrics and the call
// durations as OTLP metrics and a Prometheus /metrics endpoint. It owns no
// table and serves no method.
package telemetry

import (
	"github.com/wandering-compiler/plugins/telemetry/gen"
	"github.com/wandering-compiler/plugins/telemetry/handlers"
)

// RegisterPlugin registers the exporter.
func RegisterPlugin(cfg *gen.EnvConfig, registry gen.HandlerRegistry, _ gen.ClientSet) error {
	if cfg == nil {
		cfg = &gen.EnvConfig{}
	}
	return handlers.Register(cfg, registry)
}

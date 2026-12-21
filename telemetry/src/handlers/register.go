// Package handlers registers the telemetry plugin's exporter (the exporter
// itself is lib/telemetry, which keeps the OTLP wire messages it links in the
// plugin's own module).
package handlers

import (
	"context"
	"log"

	"github.com/wandering-compiler/plugins/telemetry/gen"
	"github.com/wandering-compiler/plugins/telemetry/lib/telemetry"
)

// Register registers the exporter of this activation's settings.
func Register(cfg *gen.EnvConfig, registry gen.HandlerRegistry) error {
	o, err := telemetry.OptionsOf(telemetry.Settings{
		Endpoint: cfg.Endpoint, TLS: cfg.TLS, Headers: cfg.Headers.Reveal(),
		Interval: cfg.Interval, Timeout: cfg.Timeout, Compression: cfg.Compression,
		SampleThreshold: cfg.SampleThreshold, SampleRatio: cfg.SampleRatio,
		SlowThreshold: cfg.SlowThreshold, Hold: cfg.Hold,
	})
	if err != nil {
		return err
	}
	if o.TracesURL == "" && o.MetricsURL == "" {
		log.Printf("telemetry plugin: no OTLP endpoint is set (the plugin's endpoint setting, OTEL_EXPORTER_OTLP_ENDPOINT or W17_OTEL_ENDPOINT) — nothing is pushed; /metrics is served on the exporter listener")
	}
	e := telemetry.New(o)
	if err := registry.RegisterExporter(telemetry.Name, e); err != nil {
		return err
	}
	// The bundle flushes and stops the exporter in its drain (the exporter
	// lifecycle); a bundle that never started its subscriber stops it here.
	registry.RegisterShutdown(func(ctx context.Context) error { return e.Stop(ctx) })
	return nil
}

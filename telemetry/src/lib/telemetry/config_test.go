package telemetry

import (
	"strings"
	"testing"
	"time"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// The plugin's settings over the environment: its endpoint wins, a
// deployment that only names W17_OTEL_ENDPOINT / OTEL_EXPORTER_OTLP_* keeps
// exporting, its headers are laid over the standard ones.
func TestOptionsOf(t *testing.T) {
	o, err := optionsOf(Settings{}, envOf(map[string]string{EnvEndpoint: "w17-tracing:4318"}))
	if err != nil || o.TracesURL != "http://w17-tracing:4318/v1/traces" || o.MetricsURL != "http://w17-tracing:4318/v1/metrics" {
		t.Fatalf("W17_OTEL_ENDPOINT alone: %+v %v", o, err)
	}
	if o.Sampling.Threshold != 0 || o.Sampling.RatioSet {
		t.Errorf("sampling without settings: %+v", o.Sampling)
	}
	o, err = optionsOf(Settings{Endpoint: "collector.example:4318", TLS: true, Headers: "api-key=s%3D1", Interval: "15s", Timeout: "3s", Compression: "none",
		SampleThreshold: 50, SampleRatio: "0.25", SlowThreshold: "750ms", Hold: "2s"},
		envOf(map[string]string{EnvOTLPEndpoint: "http://ignored:4318", EnvOTLPHeaders: "api-key=old,x=1", EnvMetricsExporter: "none"}))
	if err != nil {
		t.Fatal(err)
	}
	if o.TracesURL != "https://collector.example:4318/v1/traces" || o.MetricsURL != "" || o.Gzip ||
		o.Headers["api-key"] != "s=1" || o.Headers["x"] != "1" || o.Interval != 15*time.Second || o.Timeout != 3*time.Second {
		t.Fatalf("settings: %+v", o)
	}
	if s := o.Sampling; s.Threshold != 50 || !s.RatioSet || s.Ratio != 0.25 || s.Slow != 750*time.Millisecond || s.Hold != 2*time.Second {
		t.Fatalf("sampling: %+v", s)
	}
	o, _ = optionsOf(Settings{Endpoint: "https://otlp.example/base/"}, envOf(nil))
	if o.TracesURL != "https://otlp.example/base/v1/traces" || !o.Gzip {
		t.Fatalf("a base URL: %+v", o)
	}
	for _, bad := range []Settings{{Interval: "soon"}, {Timeout: "-1s"}, {Compression: "zstd"}, {SampleRatio: "1.5"}, {SampleRatio: "x"}, {SampleThreshold: -1}, {SlowThreshold: "1"}, {Hold: "0s"}} {
		if _, err := optionsOf(bad, envOf(nil)); err == nil || !strings.Contains(err.Error(), "telemetry plugin:") {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

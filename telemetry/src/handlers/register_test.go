package handlers

import (
	"context"
	"testing"

	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	"github.com/wandering-compiler/sdk/go/service/secret"

	"github.com/wandering-compiler/plugins/telemetry/gen"
)

type fakeRegistry struct {
	exporters map[string]exporter.Exporter
	shutdowns []func(context.Context) error
}

func (r *fakeRegistry) RegisterShutdown(fn func(context.Context) error) {
	r.shutdowns = append(r.shutdowns, fn)
}

func (r *fakeRegistry) RegisterExporter(name string, e exporter.Exporter) error {
	if r.exporters == nil {
		r.exporters = map[string]exporter.Exporter{}
	}
	r.exporters[name] = e
	return nil
}

// RegisterPlugin's path: one exporter named telemetry — the Drop pressure,
// no bodies, no metadata — serving /metrics; a setting that does not parse
// refuses the boot.
func TestRegister(t *testing.T) {
	reg := &fakeRegistry{}
	if err := Register(&gen.EnvConfig{Endpoint: "c:4318", Headers: secret.New("k=v"), SampleThreshold: 50}, reg); err != nil {
		t.Fatal(err)
	}
	e := reg.exporters["telemetry"]
	if e == nil || len(reg.shutdowns) != 1 {
		t.Fatalf("registered %v, %d shutdowns", reg.exporters, len(reg.shutdowns))
	}
	if d := e.Declare(); d.Pressure != exporter.Drop || d.Bodies || d.Metadata {
		t.Errorf("declaration %+v", d)
	}
	var s exporter.Set
	if err := s.Add("telemetry-telemetry", e); err != nil {
		t.Fatal(err)
	}
	st, err := s.Start(context.Background(), exporter.Host{Domain: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Endpoints) != 1 || st.Endpoints[0].Path != "/metrics" {
		t.Errorf("endpoints %v", st.Endpoints)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := reg.shutdowns[0](context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := Register(&gen.EnvConfig{SampleRatio: "2"}, &fakeRegistry{}); err == nil {
		t.Error("a ratio of 2 registered")
	}
}

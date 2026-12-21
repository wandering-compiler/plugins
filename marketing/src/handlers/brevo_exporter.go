package handlers

import (
	"context"
	"errors"
	"fmt"

	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	w17pb "github.com/wandering-compiler/sdk/go/pb/w17"

	"github.com/wandering-compiler/plugins/marketing/gen"
)

// The system_events feature: the marketing records are read as a system-events
// exporter (sdk lib/sysevents/exporter, plugin.yaml exporters) instead of the
// deprecated request consumer — the same records (exporter.RequestView is what
// the consumer adapter is built on), the same Brevo calls.
func init() {
	registerExporter = func(t *brevoTool, registry gen.HandlerRegistry) error {
		return registry.RegisterExporter("brevo", &brevoExporter{t: t})
	}
}

// brevoExporter is the tool as an exporter.
type brevoExporter struct {
	t *brevoTool
	// view reads the batches as marketing records; set by Start.
	view *exporter.RequestView
}

// Declare is the exporter's declaration: the marketing calls (the gateway's,
// or what `sources` selects), with the caller's metadata — the user, the
// organization, the account type and the consent are read from it — and no
// bodies: no request or response field ever reaches Brevo, so none is
// decoded for the plugin, and the inner tiers record no body for it. Slow:
// a record must not be lost, and a Brevo failure redelivers the batch.
func (e *brevoExporter) Declare() exporter.Declaration {
	return exporter.Declaration{
		Pressure: exporter.Slow,
		Metadata: true,
		Sources:  e.t.sources,
		Purposes: []exporter.Purpose{exporter.PurposeMarketing},
	}
}

// Start builds the view the batches are read through: the records the
// gateway's request stream gave the plugin before system events, the same
// fields from the same events.
func (e *brevoExporter) Start(_ context.Context, host exporter.Host) error {
	v, err := exporter.NewRequestView(host, exporter.PurposeMarketing, e.t.sources)
	if err != nil {
		return fmt.Errorf("marketing plugin: %w", err)
	}
	e.view = v
	return nil
}

// Export sends a batch's marketing records to Brevo, one subject at a time in
// the order the subjects first appear (consumeRecords); a subject's failure
// is returned with its subject and fails the delivery, which the stream
// redelivers — what was sent is skipped then (SentEvent).
func (e *brevoExporter) Export(ctx context.Context, b exporter.Batch) error {
	var errs []error
	for _, g := range e.view.Groups(b) {
		metas := make([]*w17pb.RequestEventMeta, len(g.Records))
		for i, r := range g.Records {
			metas[i] = r.Meta
		}
		if err := e.t.consumeRecords(ctx, metas); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", g.Subject, err))
		}
	}
	return errors.Join(errs...)
}

// Flush holds nothing: every record is written in Export.
func (e *brevoExporter) Flush(context.Context) error { return nil }

// Stop: the background loops stop with the bundle's shutdown hook
// (RegisterShutdown in setupBrevo).
func (e *brevoExporter) Stop(context.Context) error { return nil }

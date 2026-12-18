package telemetry

import (
	"context"
	"errors"

	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	"github.com/wandering-compiler/sdk/go/lib/sysevents/subscriber"
)

// The tests carried over from the SDK's telemetry consumer build their
// batches the way the subscriber hands them over; these keep them reading
// as they did.

// Consumer is the SDK consumer's name for the exporter.
type Consumer = Exporter

// Consume hands b to Export as the subscriber does (exporter.BatchOf: every
// event — the exporter declares no narrowing).
func (e *Exporter) Consume(ctx context.Context, b *subscriber.Batch) error {
	return e.Export(ctx, exporter.BatchOf(b))
}

// Close is the bundle's drain: Flush, then Stop.
func (e *Exporter) Close(ctx context.Context) error {
	return errors.Join(e.Flush(ctx), e.Stop(ctx))
}

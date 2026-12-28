// Package telemetry is the telemetry plugin's exporter: a system-events
// exporter (sdk lib/sysevents/exporter) that turns the domain's stream into
// what a tracing and metrics backend reads, so the binaries that record the
// events link no telemetry SDK.
//
//   - Traces: one OTLP span per call event (KIND_UNARY / KIND_STREAM, a
//     SERVER span) and per outbound call (KIND_CLIENT, a CLIENT span), with
//     the event's own trace, span and parent ids — the events of one
//     request, recorded by several nodes, are one trace. Sent over
//     OTLP/HTTP protobuf (POST <endpoint>/v1/traces) from a bounded buffer,
//     sampled per trace above a rate (sampling.go).
//   - Metrics: the processes' snapshots (KIND_METRICS, cumulative), the
//     latest kept per process, plus the call durations derived from the
//     call events (rpc.server.call.duration, http.server.request.duration),
//     exported over OTLP/HTTP (POST <endpoint>/v1/metrics, cumulative
//     temporality) every interval, and served in the Prometheus text
//     format on the bundle's exporter listener (`/metrics`,
//     exporter.EndpointExporter). The derived durations count EVERY call
//     event the exporter receives — sampling only decides which spans are
//     sent — so they are exact.
//
// # No OpenTelemetry in the binary
//
// The exporter encodes OTLP with the protocol's wire messages
// (go.opentelemetry.io/proto/otlp) and sends it with net/http. It links no
// OpenTelemetry API or SDK, no contrib instrumentation and no Prometheus
// client, and installs no global hook (no tracer or meter provider, no
// propagator, no HTTP or gRPC wrapper): the rest of the binary it is
// composed into stays as OpenTelemetry-free as code generated for w17 0.3
// is.
//
// # Replicas
//
// The subscriber's replicas share one consumer group: each batch reaches
// ONE replica, so each replica's exporter sees only the batches it was
// handed. Its /metrics exposes what it consumed and Prometheus sums the
// replicas (sum by the metric's labels): the cumulative values of one
// process's snapshots are each held by the replica that consumed that
// process's latest snapshot, and two replicas holding snapshots of the
// same process both report it until the older one is evicted
// ([Options.StaleAfter]) — a sum over replicas then counts it twice for at
// most that long. Run one replica, or scrape the replicas' sum, knowing
// that. The derived durations are counted once each (by the replica that
// consumed the event).
//
// # Idempotence
//
// A batch redelivered is harmless: a snapshot is cumulative (the latest
// per process wins, an older or equal one is ignored), and a call event
// already seen — by (trace_id, span_id), among the last [DedupWindow] — is
// neither exported nor counted again.
//
// The exporter declares the Drop pressure: telemetry never slows the
// marketing or audit exporters; a full buffer drops the batch for it alone,
// counted.
//
// What leaves: ids, names, timing, codes, the route template, the HTTP
// method and status, the client address and user agent, the request id,
// the origin, message counts and an outbound call's peer, template, host,
// status, attempts and notes. Never a URL path, a body, or the call's
// metadata — the exporter declares it reads neither, so the subscriber does
// not even decode them for it.
//
// It lives under lib/, not handlers/: lib/ stays in the plugin's module, so
// the OTLP wire messages it links are the plugin's requirement, never the
// consuming bundle's.
package telemetry

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wandering-compiler/sdk/go/lib/egress"
	"github.com/wandering-compiler/sdk/go/lib/metrics"
	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	syseventspb "github.com/wandering-compiler/sdk/go/pb/w17/sysevents"
)

// Name is the exporter's name in plugin.yaml `exporters`.
const Name = "telemetry"

// Defaults for an [Options] field left zero.
const (
	DefaultInterval    = 60 * time.Second
	DefaultTimeout     = 10 * time.Second
	DefaultSpanBuffer  = 8192
	DefaultBatchSpans  = 512
	DefaultFlushEvery  = time.Second
	DefaultMaxAttempts = 5
	DefaultStaleAfter  = 24 * time.Hour
	// DedupWindow is how many recent (trace_id, span_id) pairs the
	// exporter remembers to skip a redelivered event.
	DedupWindow = 1 << 16
)

// Options configure an [Exporter]. [OptionsFromEnv] reads them from the
// standard OTLP environment; the plugin's own settings are laid over them
// (config.go).
type Options struct {
	// TracesURL and MetricsURL are the full OTLP/HTTP URLs spans and
	// metrics are POSTed to; "" turns that export off.
	TracesURL, MetricsURL string
	// Headers are sent with every export (a backend's API key).
	Headers map[string]string
	// Gzip compresses the export bodies.
	Gzip bool
	// Interval is the metrics export interval. 0 → DefaultInterval.
	Interval time.Duration
	// Timeout bounds one export request. 0 → DefaultTimeout.
	Timeout time.Duration
	// SpanBuffer bounds the spans waiting for export, and separately the
	// spans held for their trace's decision; a span over it is dropped
	// (counted) — a held one is decided at once instead. 0 →
	// DefaultSpanBuffer.
	SpanBuffer int
	// BatchSpans is the spans per export request. 0 → DefaultBatchSpans.
	BatchSpans int
	// FlushEvery is how often waiting spans are exported (and held traces
	// past their hold decided). 0 → DefaultFlushEvery.
	FlushEvery time.Duration
	// MaxAttempts bounds an export's attempts; the backoff between them
	// doubles from 200 ms. 0 → DefaultMaxAttempts.
	MaxAttempts int
	// StaleAfter evicts a process whose last snapshot is older. 0 →
	// DefaultStaleAfter.
	StaleAfter time.Duration
	// Client sends the exports. nil → a client with Timeout.
	Client *http.Client
	// Buffer is the subscriber's buffer for the exporter, in batches
	// (Declaration.Buffer). 0 → the subscriber's default.
	Buffer int
	// Sampling decides which traces' spans are exported (sampling.go).
	Sampling Sampling
}

func (o Options) withDefaults() Options {
	if o.Interval <= 0 {
		o.Interval = DefaultInterval
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.SpanBuffer <= 0 {
		o.SpanBuffer = DefaultSpanBuffer
	}
	if o.BatchSpans <= 0 {
		o.BatchSpans = DefaultBatchSpans
	}
	if o.FlushEvery <= 0 {
		o.FlushEvery = DefaultFlushEvery
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = DefaultMaxAttempts
	}
	if o.StaleAfter <= 0 {
		o.StaleAfter = DefaultStaleAfter
	}
	if o.Client == nil {
		// No redirect is followed: Go would carry the export's headers (a
		// backend's API key) to wherever one points. A collector commonly
		// runs beside the deployment, so its own networks are allowed.
		c, err := egress.GuardedHTTPClient(o.Timeout, "private", "loopback", "link_local")
		if err != nil {
			panic(err) // an unknown address class above: a bug of this file
		}
		o.Client = c
	}
	o.Sampling = o.Sampling.withDefaults()
	return o
}

// The exporter's own metrics, on the process registry (the subscriber
// process's own recorder reports them).
const metricsScope = "github.com/wandering-compiler/plugins/telemetry"

var (
	spansDroppedC    = metrics.Default.Counter("w17.telemetry.spans_dropped", "{span}", "Spans dropped: the export buffer was full, or every export attempt failed.", metrics.Scope(metricsScope))
	spansSampledOutC = metrics.Default.Counter("w17.telemetry.spans_sampled_out", "{span}", "Spans not exported: their trace was sampled out.", metrics.Scope(metricsScope))
	exportsC         = metrics.Default.Counter("w17.telemetry.exports", "{request}", "OTLP export requests, by signal and outcome.", metrics.Scope(metricsScope))
	duplicateEventsC = metrics.Default.Counter("w17.telemetry.duplicates", "{event}", "Call events seen again (a redelivered batch) and skipped.", metrics.Scope(metricsScope))
)

// Exporter is the telemetry exporter. Start starts its export loop; Flush
// exports what it holds; Stop ends the loop.
type Exporter struct {
	o     Options
	start time.Time
	now   func() time.Time

	mu      sync.Mutex
	spans   []*pendingSpan // waiting for export
	seen    dedup
	procs   map[procKey]*procMetrics
	derived *derivedMetrics
	sampler *sampler

	wake      chan struct{}
	stop      chan struct{}
	done      chan struct{}
	started   bool
	flushed   atomic.Bool
	closeOnce sync.Once
}

var _ exporter.EndpointExporter = (*Exporter)(nil)

// New is an Exporter with o; its export loop runs from Start until Stop.
// With neither URL set it still keeps the metrics for /metrics.
func New(o Options) *Exporter {
	o = o.withDefaults()
	e := &Exporter{
		o: o, start: time.Now(), now: time.Now,
		seen:    newDedup(DedupWindow),
		procs:   map[procKey]*procMetrics{},
		derived: newDerived(),
		wake:    make(chan struct{}, 1),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	e.sampler = newSampler(o.Sampling, o.SpanBuffer)
	return e
}

// Declare: every event (calls of every node, outbound calls, the metrics
// snapshots), no bodies, no metadata — they never leave — and the Drop
// pressure.
func (e *Exporter) Declare() exporter.Declaration {
	return exporter.Declaration{Pressure: exporter.Drop, Buffer: e.o.Buffer}
}

// Start runs the export loop.
func (e *Exporter) Start(context.Context, exporter.Host) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started {
		e.started = true
		go e.loop()
	}
	return nil
}

// Endpoints is /metrics: every series the exporter holds, in the
// Prometheus text format ([Exporter.Handler]).
func (e *Exporter) Endpoints() []exporter.Endpoint {
	return []exporter.Endpoint{{Path: "/metrics", Handler: e.Handler()}}
}

// Export takes one batch: its call events become spans (sampled per trace)
// and derived durations (every one), its metrics snapshots replace older
// ones of the same process. It never fails: telemetry is best effort.
func (e *Exporter) Export(_ context.Context, b exporter.Batch) error {
	now := e.now()
	h := b.Header()
	e.mu.Lock()
	defer e.mu.Unlock()
	queued := false
	for i := 0; i < b.Len(); i++ {
		ev := b.Event(i)
		raw := ev.Raw()
		switch raw.GetKind() {
		case syseventspb.Kind_KIND_METRICS:
			e.takeSnapshot(h, raw)
		case syseventspb.Kind_KIND_UNARY, syseventspb.Kind_KIND_STREAM, syseventspb.Kind_KIND_CLIENT:
			if !e.seen.add(raw.GetTraceId(), raw.GetSpanId()) {
				duplicateEventsC.Add(1)
				continue
			}
			e.derived.observe(h.Service, ev)
			if e.o.TracesURL == "" {
				continue
			}
			p := &pendingSpan{res: resourceOf(h, raw.GetOrigin()), span: spanOf(ev)}
			if e.queue(e.sampler.route(now, h, ev, p)) {
				queued = true
			}
		}
	}
	if queued && len(e.spans) >= e.o.BatchSpans {
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
	return nil
}

// queue adds spans to the export buffer, dropping (counted) past
// SpanBuffer. The caller holds e.mu.
func (e *Exporter) queue(spans []*pendingSpan) bool {
	queued := false
	for _, s := range spans {
		if len(e.spans) >= e.o.SpanBuffer {
			spansDroppedC.Add(1)
			continue
		}
		e.spans = append(e.spans, s)
		queued = true
	}
	return queued
}

// Flush decides every trace still held for its root, then exports the
// waiting spans and the metrics once, within ctx.
func (e *Exporter) Flush(ctx context.Context) error {
	e.mu.Lock()
	e.queue(e.sampler.drain())
	e.mu.Unlock()
	e.exportSpans(ctx)
	e.exportMetrics(ctx)
	e.flushed.Store(true)
	return ctx.Err()
}

// Stop ends the export loop (which exports once more on its way out),
// within ctx.
func (e *Exporter) Stop(ctx context.Context) error {
	e.closeOnce.Do(func() { close(e.stop) })
	e.mu.Lock()
	started := e.started
	e.mu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-e.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// loop exports waiting spans every FlushEvery (or when a batch is full),
// decides the held traces past their hold, and exports the metrics every
// Interval.
func (e *Exporter) loop() {
	defer close(e.done)
	flush := time.NewTicker(e.o.FlushEvery)
	defer flush.Stop()
	metricsT := time.NewTicker(e.o.Interval)
	defer metricsT.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-e.stop:
			// The last export gets the request timeout, then gives up.
			time.AfterFunc(e.o.Timeout*time.Duration(e.o.MaxAttempts), cancel)
		case <-ctx.Done():
		}
	}()
	for {
		select {
		case <-flush.C:
			e.mu.Lock()
			e.queue(e.sampler.expire(e.now()))
			e.mu.Unlock()
			e.exportSpans(ctx)
		case <-e.wake:
			e.exportSpans(ctx)
		case <-metricsT.C:
			e.exportMetrics(ctx)
		case <-e.stop:
			// The bundle's drain flushed already; a Stop without a Flush
			// (a bundle whose subscriber never started) exports here.
			if !e.flushed.Load() {
				e.mu.Lock()
				e.queue(e.sampler.drain())
				e.mu.Unlock()
				e.exportSpans(ctx)
				e.exportMetrics(ctx)
			}
			return
		}
	}
}

// exportSpans sends every waiting span, BatchSpans per request.
func (e *Exporter) exportSpans(ctx context.Context) {
	for {
		e.mu.Lock()
		n := min(len(e.spans), e.o.BatchSpans)
		batch := e.spans[:n:n]
		e.spans = e.spans[n:]
		if len(e.spans) == 0 {
			e.spans = nil
		}
		e.mu.Unlock()
		if n == 0 || e.o.TracesURL == "" {
			return
		}
		body := tracesRequest(batch)
		if err := e.post(ctx, e.o.TracesURL, body); err != nil {
			exportsC.Add(1, metrics.A("signal", "traces"), metrics.A("outcome", "failed"))
			spansDroppedC.Add(int64(n))
			if ctx.Err() != nil {
				return
			}
			continue
		}
		exportsC.Add(1, metrics.A("signal", "traces"), metrics.A("outcome", "ok"))
	}
}

// exportMetrics sends every process's latest snapshot and the derived
// durations.
func (e *Exporter) exportMetrics(ctx context.Context) {
	if e.o.MetricsURL == "" {
		e.mu.Lock()
		e.evictStale(time.Now())
		e.mu.Unlock()
		return
	}
	e.mu.Lock()
	e.evictStale(time.Now())
	body := e.metricsRequest()
	e.mu.Unlock()
	if body == nil {
		return
	}
	outcome := "ok"
	if err := e.post(ctx, e.o.MetricsURL, body); err != nil {
		outcome = "failed"
	}
	exportsC.Add(1, metrics.A("signal", "metrics"), metrics.A("outcome", outcome))
}

// errPermanent is an export the receiver refused for good (a 4xx other
// than 429): not retried.
var errPermanent = errors.New("telemetry: the receiver refused the export")

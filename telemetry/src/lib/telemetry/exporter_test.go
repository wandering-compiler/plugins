package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/wandering-compiler/sdk/go/lib/metrics"
	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	"github.com/wandering-compiler/sdk/go/lib/sysevents/subscriber"
	syseventspb "github.com/wandering-compiler/sdk/go/pb/w17/sysevents"
)

// receiver is an OTLP/HTTP receiver: it decodes what it is sent.
type receiver struct {
	mu      sync.Mutex
	traces  []*coltracepb.ExportTraceServiceRequest
	metrics []*colmetricspb.ExportMetricsServiceRequest
	headers []http.Header
	block   chan struct{} // when set, every request waits for it
	status  int           // answered; 0 → 200
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if rc.block != nil {
		<-rc.block
	}
	body, _ := io.ReadAll(r.Body)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		body, _ = io.ReadAll(zr)
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.headers = append(rc.headers, r.Header.Clone())
	if rc.status != 0 {
		w.WriteHeader(rc.status)
		return
	}
	switch r.URL.Path {
	case "/v1/traces":
		var req coltracepb.ExportTraceServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		rc.traces = append(rc.traces, &req)
	case "/v1/metrics":
		var req colmetricspb.ExportMetricsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		rc.metrics = append(rc.metrics, &req)
	default:
		http.NotFound(w, r)
	}
}

func (rc *receiver) spans() map[string]*tracepb.Span {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := map[string]*tracepb.Span{}
	for _, req := range rc.traces {
		for _, rs := range req.GetResourceSpans() {
			for _, ss := range rs.GetScopeSpans() {
				for _, s := range ss.GetSpans() {
					out[s.GetName()] = s
				}
			}
		}
	}
	return out
}

func newConsumer(t *testing.T, o Options) (*Consumer, *receiver) {
	t.Helper()
	rc := &receiver{}
	srv := httptest.NewServer(rc)
	t.Cleanup(srv.Close)
	if o.TracesURL == "" {
		o.TracesURL = srv.URL + "/v1/traces"
	}
	if o.MetricsURL == "" {
		o.MetricsURL = srv.URL + "/v1/metrics"
	}
	if o.Interval == 0 {
		o.Interval = time.Hour
	}
	if o.FlushEvery == 0 {
		o.FlushEvery = time.Hour
	}
	c := New(o)
	_ = c.Start(context.Background(), exporter.Host{Domain: "app"})
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c, rc
}

func closeC(t *testing.T, c *Consumer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

var (
	traceID = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	// An hour ago, not a fixed date: the consumer evicts a process whose
	// last snapshot is older than StaleAfter (a day by default) against the
	// wall clock, so a fixed date stops these tests passing a day later.
	t0 = time.Now().Add(-time.Hour).Truncate(time.Second).UnixNano()
)

func span(id byte) []byte { return []byte{id, 0, 0, 0, 0, 0, 0, 1} }

// A REST request, the storage call it made, and an outbound call of the
// business tier: one trace, three nodes.
func traceBatches() []*subscriber.Batch {
	gw := &subscriber.Batch{Service: "app-gateway", Instance: "gw-1", Environment: "prod", ServiceVersion: "1.4.0", Events: []*subscriber.Event{subscriber.NewEvent(
		&syseventspb.SystemEvent{
			Kind: syseventspb.Kind_KIND_UNARY, TraceId: traceID, SpanId: span(1), StartUnixNano: t0, DurationNanos: int64(30 * time.Millisecond),
			Origin: "rest", Code: uint32(codes.OK),
			Edge: &syseventspb.Edge{Route: "/api/v1/notes", HttpStatus: 201, HttpMethod: "POST", RequestId: "req-1",
				Client: &syseventspb.Client{Ip: "203.0.113.9", UserAgent: "curl/8", Referrer: "https://ref.example/?secret=1"}},
			Metadata: map[string]string{"x-w17-user": "never exported"},
		}, "/app.v1.Notes/Create", nil, nil)}}
	st := &subscriber.Batch{Service: "app-storage", Instance: "st-1", Events: []*subscriber.Event{subscriber.NewEvent(
		&syseventspb.SystemEvent{
			Kind: syseventspb.Kind_KIND_UNARY, TraceId: traceID, SpanId: span(2), ParentSpanId: span(1), StartUnixNano: t0 + 1e6,
			DurationNanos: int64(5 * time.Millisecond), Origin: "storage", Code: uint32(codes.Unavailable), Error: "db down",
		}, "/app.v1.NotesStore/Insert", nil, nil), subscriber.NewEvent(
		&syseventspb.SystemEvent{
			Kind: syseventspb.Kind_KIND_CLIENT, TraceId: traceID, SpanId: span(3), ParentSpanId: span(2), StartUnixNano: t0 + 2e6,
			DurationNanos: int64(time.Millisecond), Origin: "business", Code: uint32(codes.Unavailable), Error: "upstream unreachable",
			Outbound: &syseventspb.Outbound{Peer: "payments", Method: "POST", UrlTemplate: "/v1/charges", ServerAddress: "pay.example",
				HttpStatus: 503, Attempts: 3, Name: "payments POST /v1/charges", Attributes: map[string]string{"w17.mail.provider": "x"},
				Notes: []*syseventspb.Note{{Name: "egress.retry", TimeUnixNano: t0 + 3e6, Attrs: map[string]string{"cause": "HTTP 503"}}}},
		}, "", nil, nil)}}
	return []*subscriber.Batch{gw, st}
}

func attrsOf(kvs []*commonpb.KeyValue) map[string]any {
	out := map[string]any{}
	for _, kv := range kvs {
		switch v := kv.GetValue().GetValue().(type) {
		case *commonpb.AnyValue_StringValue:
			out[kv.GetKey()] = v.StringValue
		case *commonpb.AnyValue_IntValue:
			out[kv.GetKey()] = v.IntValue
		case *commonpb.AnyValue_BoolValue:
			out[kv.GetKey()] = v.BoolValue
		}
	}
	return out
}

// The OTLP trace export: one span per call and outbound event, its ids,
// kind, name, status and semconv attributes, resources per process and
// node — and never the path, a body or the metadata.
func TestTraces_OTLPExport(t *testing.T) {
	c, rc := newConsumer(t, Options{Gzip: true, Headers: map[string]string{"x-api-key": "k1"}})
	for _, b := range traceBatches() {
		if err := c.Consume(context.Background(), b); err != nil {
			t.Fatal(err)
		}
	}
	closeC(t, c)
	spans := rc.spans()
	if len(spans) != 3 {
		t.Fatalf("spans: %v", spans)
	}
	if h := rc.headers[0]; h.Get("x-api-key") != "k1" || h.Get("Content-Type") != "application/x-protobuf" || h.Get("Content-Encoding") != "gzip" {
		t.Fatalf("headers: %v", h)
	}

	rest := spans["POST /api/v1/notes"]
	if rest == nil || rest.GetKind() != tracepb.Span_SPAN_KIND_SERVER || string(rest.GetTraceId()) != string(traceID) ||
		string(rest.GetSpanId()) != string(span(1)) || len(rest.GetParentSpanId()) != 0 ||
		rest.GetStartTimeUnixNano() != uint64(t0) || rest.GetEndTimeUnixNano() != uint64(t0)+uint64(30*time.Millisecond) || rest.GetStatus() != nil {
		t.Fatalf("rest span: %v", rest)
	}
	a := attrsOf(rest.GetAttributes())
	for k, want := range map[string]any{
		"http.route": "/api/v1/notes", "http.request.method": "POST", "http.response.status_code": int64(201),
		"client.address": "203.0.113.9", "user_agent.original": "curl/8", "w17.request_id": "req-1", "w17.origin": "rest",
		"rpc.system": "grpc", "rpc.service": "app.v1.Notes", "rpc.method": "Create", "rpc.grpc.status_code": int64(0),
	} {
		if a[k] != want {
			t.Errorf("rest %s = %v, want %v", k, a[k], want)
		}
	}
	for k := range a {
		if strings.HasPrefix(k, "url.") || strings.Contains(k, "referrer") || strings.Contains(k, "x-w17") {
			t.Errorf("rest span carries %s", k)
		}
	}

	st := spans["app.v1.NotesStore/Insert"]
	if st == nil || string(st.GetParentSpanId()) != string(span(1)) || st.GetStatus().GetCode() != tracepb.Status_STATUS_CODE_ERROR || st.GetStatus().GetMessage() != "db down" {
		t.Fatalf("storage span: %v", st)
	}
	if attrsOf(st.GetAttributes())["rpc.grpc.status_code"] != int64(codes.Unavailable) {
		t.Errorf("storage attributes: %v", attrsOf(st.GetAttributes()))
	}

	cl := spans["payments POST /v1/charges"]
	if cl == nil || cl.GetKind() != tracepb.Span_SPAN_KIND_CLIENT || string(cl.GetParentSpanId()) != string(span(2)) || cl.GetStatus().GetCode() != tracepb.Status_STATUS_CODE_ERROR {
		t.Fatalf("client span: %v", cl)
	}
	ca := attrsOf(cl.GetAttributes())
	for k, want := range map[string]any{
		"peer.service": "payments", "http.request.method": "POST", "url.template": "/v1/charges", "server.address": "pay.example",
		"http.response.status_code": int64(503), "w17.outbound.attempts": int64(3), "w17.mail.provider": "x",
	} {
		if ca[k] != want {
			t.Errorf("client %s = %v, want %v", k, ca[k], want)
		}
	}
	if len(cl.GetEvents()) != 1 || cl.GetEvents()[0].GetName() != "egress.retry" || attrsOf(cl.GetEvents()[0].GetAttributes())["cause"] != "HTTP 503" {
		t.Fatalf("client notes: %v", cl.GetEvents())
	}

	// Resources: one per process and node.
	res := map[string]map[string]any{}
	for _, req := range rc.traces {
		for _, rs := range req.GetResourceSpans() {
			ra := attrsOf(rs.GetResource().GetAttributes())
			res[ra["service.name"].(string)+"/"+ra["w17.origin"].(string)] = ra
			if rs.GetScopeSpans()[0].GetScope().GetName() != ScopeName {
				t.Errorf("scope %q", rs.GetScopeSpans()[0].GetScope().GetName())
			}
		}
	}
	if gw := res["app-gateway/rest"]; gw["service.instance.id"] != "gw-1" || gw["deployment.environment.name"] != "prod" || gw["service.version"] != "1.4.0" {
		t.Fatalf("gateway resource: %v", gw)
	}
	if _, ok := res["app-storage/business"]; !ok || len(res) != 3 {
		t.Fatalf("resources: %v", res)
	}
}

// A redelivered batch is not exported or counted again.
func TestTraces_DuplicateBatchIsSkipped(t *testing.T) {
	c, rc := newConsumer(t, Options{})
	b := traceBatches()[0]
	_ = c.Consume(context.Background(), b)
	_ = c.Consume(context.Background(), b)
	closeC(t, c)
	n := 0
	for _, req := range rc.traces {
		for _, rs := range req.GetResourceSpans() {
			n += len(rs.GetScopeSpans()[0].GetSpans())
		}
	}
	if n != 1 {
		t.Fatalf("%d spans exported for one event delivered twice", n)
	}
	hist := findDerived(c, "http.server.request.duration")
	if hist == nil || hist.GetHistogram().GetCount() != 1 {
		t.Fatalf("derived duration: %v", hist)
	}
}

// A call event counts as its weight calls in the derived durations: an
// absent weight (0) is one call, weight 10 ten — in the count, the bucket
// and the sum — so a sampled stream still reports the true rate.
func TestMetrics_DerivedDurationsCountTheWeight(t *testing.T) {
	for _, tc := range []struct {
		name    string
		weights []uint32
		want    uint64
	}{
		{"absent", []uint32{0}, 1},
		{"one", []uint32{1}, 1},
		{"ten", []uint32{10}, 10},
		{"mixed", []uint32{0, 10, 1, 3}, 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(Options{Interval: time.Hour, FlushEvery: time.Hour})
			var evs []*subscriber.Event
			for i, w := range tc.weights {
				evs = append(evs, subscriber.NewEvent(&syseventspb.SystemEvent{
					Kind: syseventspb.Kind_KIND_UNARY, TraceId: traceID, SpanId: span(byte(40 + i)), StartUnixNano: t0,
					DurationNanos: int64(30 * time.Millisecond), Origin: "storage", Weight: w,
				}, "/app.v1.NotesStore/Insert", nil, nil))
			}
			_ = c.Consume(context.Background(), &subscriber.Batch{Service: "app-storage", Instance: "st-1", Events: evs})
			h := findDerived(c, "rpc.server.call.duration").GetHistogram()
			if h.GetCount() != tc.want {
				t.Fatalf("count %d, want %d", h.GetCount(), tc.want)
			}
			// 30 ms lands in the (0.025, 0.05] bucket, every observation of it.
			var inBucket uint64
			for i, b := range h.GetBounds() {
				if b == 0.05 {
					inBucket = h.GetBucketCounts()[i]
				}
			}
			if inBucket != tc.want {
				t.Fatalf("bucket count %d, want %d (%v)", inBucket, tc.want, h.GetBucketCounts())
			}
			if got, want := h.GetSum(), 0.03*float64(tc.want); got < want-1e-9 || got > want+1e-9 {
				t.Fatalf("sum %v, want %v", got, want)
			}
		})
	}
}

func findDerived(c *Consumer, name string) *syseventspb.MetricSeries {
	for _, s := range c.derived.reg.Snapshot().GetSeries() {
		if s.GetName() == name {
			return s
		}
	}
	return nil
}

// snapBatch is one process's metrics snapshot event.
func snapBatch(service, instance string, start, at int64, enqueued int64, limit int64, waits []uint64) *subscriber.Batch {
	return &subscriber.Batch{Service: service, Instance: instance, Events: []*subscriber.Event{subscriber.NewEvent(&syseventspb.SystemEvent{
		Kind: syseventspb.Kind_KIND_METRICS, Origin: "storage",
		Metrics: &syseventspb.MetricsSnapshot{StartUnixNano: start, TimeUnixNano: at, Series: []*syseventspb.MetricSeries{
			{Name: "w17.sysevents.enqueued", Unit: "{event}", Description: "System events queued.", Kind: metrics.KindCounter,
				Attributes: map[string]string{"service": service}, Value: &syseventspb.MetricSeries_IntValue{IntValue: enqueued}},
			{Name: "w17.adaptive.limit", Unit: "{call}", Kind: metrics.KindGauge,
				Attributes: map[string]string{"name": "pool"}, Value: &syseventspb.MetricSeries_IntValue{IntValue: limit}},
			{Name: "w17.batchwrite.wait", Unit: "s", Kind: metrics.KindHistogram, Attributes: map[string]string{"method": "M"},
				Value: &syseventspb.MetricSeries_Histogram{Histogram: &syseventspb.HistogramData{Bounds: []float64{1}, BucketCounts: waits, Count: waits[0] + waits[1], Sum: float64(waits[0] + 2*waits[1])}}},
		}},
	}, "", nil, nil)}}
}

// Snapshots merge per process: the latest cumulative value of each
// instance — an older or repeated snapshot changes nothing — summed over a
// service's instances (a restarted replica's predecessor kept), gauges per
// instance. The Prometheus exposition, byte for byte.
func TestMetrics_MergeAndPrometheusGolden(t *testing.T) {
	// No export configured: the consumer still keeps the metrics for
	// /metrics.
	c := New(Options{Interval: time.Hour, FlushEvery: time.Hour})
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	start1, start2 := t0, t0+int64(time.Hour)
	for _, b := range []*subscriber.Batch{
		snapBatch("app-storage", "st-1", start1, t0+1e9, 10, 4, []uint64{1, 1}),
		snapBatch("app-storage", "st-1", start1, t0+2e9, 15, 5, []uint64{2, 1}),
		snapBatch("app-storage", "st-1", start1, t0+1e9, 10, 4, []uint64{1, 1}), // late, older: ignored
		snapBatch("app-storage", "st-1", start1, t0+2e9, 15, 5, []uint64{2, 1}), // redelivered: ignored
		snapBatch("app-storage", "st-2", start1, t0+2e9, 7, 6, []uint64{0, 1}),
		// st-1 restarted: a new incarnation, its predecessor's 15 is kept.
		snapBatch("app-storage", "st-1", start2, t0+3e9, 2, 3, []uint64{1, 0}),
	} {
		_ = c.Consume(context.Background(), b)
	}
	_ = c.Consume(context.Background(), traceBatches()[0])

	rec := httptest.NewRecorder()
	c.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	got := rec.Body.String()
	want := `# HELP http_server_request_duration_seconds Duration of HTTP server requests.
# TYPE http_server_request_duration_seconds histogram
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.005"} 0
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.01"} 0
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.025"} 0
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.05"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.075"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.1"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.25"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.5"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="0.75"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="1"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="2.5"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="5"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="7.5"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="10"} 1
http_server_request_duration_seconds_bucket{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway",le="+Inf"} 1
http_server_request_duration_seconds_sum{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway"} 0.03
http_server_request_duration_seconds_count{http_request_method="POST",http_response_status_code="201",http_route="/api/v1/notes",service="app-gateway"} 1
# TYPE w17_adaptive_limit gauge
w17_adaptive_limit{instance="st-1",name="pool",origin="storage",service="app-storage"} 3
w17_adaptive_limit{instance="st-2",name="pool",origin="storage",service="app-storage"} 6
# TYPE w17_batchwrite_wait_seconds histogram
w17_batchwrite_wait_seconds_bucket{method="M",origin="storage",service="app-storage",le="1"} 3
w17_batchwrite_wait_seconds_bucket{method="M",origin="storage",service="app-storage",le="+Inf"} 5
w17_batchwrite_wait_seconds_sum{method="M",origin="storage",service="app-storage"} 7
w17_batchwrite_wait_seconds_count{method="M",origin="storage",service="app-storage"} 5
# HELP w17_sysevents_enqueued_total System events queued.
# TYPE w17_sysevents_enqueued_total counter
w17_sysevents_enqueued_total{origin="storage",service="app-storage"} 24
`
	if got != want {
		t.Fatalf("exposition:\n%s\nwant:\n%s", got, want)
	}
}

// The OTLP metric export: each process's latest snapshot under its own
// resource, cumulative from its start, and the derived durations per
// service.
func TestMetrics_OTLPExport(t *testing.T) {
	c, rc := newConsumer(t, Options{})
	_ = c.Consume(context.Background(), snapBatch("app-storage", "st-1", t0, t0+2e9, 15, 5, []uint64{2, 1}))
	for _, b := range traceBatches() {
		_ = c.Consume(context.Background(), b)
	}
	closeC(t, c)
	if len(rc.metrics) != 1 {
		t.Fatalf("%d metric exports", len(rc.metrics))
	}
	byRes := map[string]map[string]*metricspb.Metric{}
	for _, rm := range rc.metrics[0].GetResourceMetrics() {
		ra := attrsOf(rm.GetResource().GetAttributes())
		key, _ := ra["service.name"].(string)
		if inst, ok := ra["service.instance.id"].(string); ok {
			key += "/" + inst
		}
		byRes[key] = map[string]*metricspb.Metric{}
		for _, m := range rm.GetScopeMetrics()[0].GetMetrics() {
			byRes[key][m.GetName()] = m
		}
	}
	st := byRes["app-storage/st-1"]
	sum := st["w17.sysevents.enqueued"].GetSum()
	if sum == nil || !sum.GetIsMonotonic() || sum.GetAggregationTemporality() != metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE ||
		sum.GetDataPoints()[0].GetAsInt() != 15 || sum.GetDataPoints()[0].GetStartTimeUnixNano() != uint64(t0) || sum.GetDataPoints()[0].GetTimeUnixNano() != uint64(t0+2e9) {
		t.Fatalf("counter: %v", st["w17.sysevents.enqueued"])
	}
	if g := st["w17.adaptive.limit"].GetGauge(); g == nil || g.GetDataPoints()[0].GetAsInt() != 5 {
		t.Fatalf("gauge: %v", st["w17.adaptive.limit"])
	}
	if h := st["w17.batchwrite.wait"].GetHistogram(); h == nil || h.GetDataPoints()[0].GetCount() != 3 || h.GetDataPoints()[0].GetExplicitBounds()[0] != 1 {
		t.Fatalf("histogram: %v", st["w17.batchwrite.wait"])
	}
	rpc := byRes["app-storage"]["rpc.server.call.duration"].GetHistogram()
	if rpc == nil || rpc.GetDataPoints()[0].GetCount() != 1 || st["w17.batchwrite.wait"].GetUnit() != "s" {
		t.Fatalf("derived rpc: %v", byRes["app-storage"])
	}
	ra := attrsOf(rpc.GetDataPoints()[0].GetAttributes())
	if ra["rpc.method"] != "Insert" || ra["rpc.grpc.status_code"] != "14" || ra["service"] != nil {
		t.Fatalf("derived rpc attributes: %v", ra)
	}
	if byRes["app-gateway"]["http.server.request.duration"] == nil {
		t.Fatalf("no derived http duration: %v", byRes)
	}
}

// Telemetry never slows the others: Consume returns at once while the
// receiver hangs, a full span buffer drops (counted), and the consumer is
// registered with the Drop strategy.
func TestDrop_SlowReceiver(t *testing.T) {
	c, rc := newConsumer(t, Options{SpanBuffer: 4, BatchSpans: 2, MaxAttempts: 1, Timeout: 200 * time.Millisecond})
	rc.block = make(chan struct{})
	defer close(rc.block)
	if d := c.Declare(); d.Pressure != exporter.Drop || d.Bodies || d.Metadata || d.Sources != "" || len(d.Purposes) != 0 {
		t.Fatalf("declaration: %+v", d)
	}
	dropped0 := spansDroppedC.With().Value()
	start := time.Now()
	for i := range 50 {
		b := traceBatches()[0]
		b.Events[0].Raw().SpanId = span(byte(10 + i))
		_ = c.Consume(context.Background(), b)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Consume waited on the receiver: %s", d)
	}
	if n := spansDroppedC.With().Value() - dropped0; n < 40 {
		t.Fatalf("%d spans dropped, want the buffer's overflow counted", n)
	}
}

// A receiver that refuses retries the export with backoff on 503, and
// gives up (counted) after MaxAttempts.
func TestExport_RetriesThenGivesUp(t *testing.T) {
	c, rc := newConsumer(t, Options{MaxAttempts: 2})
	rc.status = http.StatusServiceUnavailable
	_ = c.Consume(context.Background(), traceBatches()[0])
	dropped0 := spansDroppedC.With().Value()
	closeC(t, c)
	rc.mu.Lock()
	n := len(rc.headers)
	rc.mu.Unlock()
	if n < 2 {
		t.Fatalf("%d attempts, want the retry", n)
	}
	if spansDroppedC.With().Value()-dropped0 != 1 {
		t.Fatal("the span given up on was not counted")
	}
}

func TestOptionsFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	o := optionsFromEnv(env(map[string]string{EnvEndpoint: "collector:4318"}))
	if o.TracesURL != "http://collector:4318/v1/traces" || o.MetricsURL != "http://collector:4318/v1/metrics" || !o.Gzip {
		t.Fatalf("w17 endpoint: %+v", o)
	}
	o = optionsFromEnv(env(map[string]string{EnvEndpoint: "collector:4318", EnvTLS: "on"}))
	if o.TracesURL != "https://collector:4318/v1/traces" {
		t.Fatalf("w17 endpoint with TLS: %+v", o)
	}
	o = optionsFromEnv(env(map[string]string{
		EnvEndpoint: "ignored:1", EnvOTLPEndpoint: "https://otlp.example/base/", EnvOTLPMetricsEndpoint: "https://m.example/x",
		EnvOTLPHeaders: "api-key=a%3Db,x=1", EnvOTLPTracesHeaders: "x=2", EnvOTLPCompression: "none",
		EnvOTLPTimeout: "2500", EnvMetricExportInterval: "15000",
	}))
	if o.TracesURL != "https://otlp.example/base/v1/traces" || o.MetricsURL != "https://m.example/x" || o.Gzip ||
		o.Headers["api-key"] != "a=b" || o.Headers["x"] != "2" || o.Timeout != 2500*time.Millisecond || o.Interval != 15*time.Second {
		t.Fatalf("standard env: %+v", o)
	}
	o = optionsFromEnv(env(map[string]string{EnvOTLPEndpoint: "http://c:4318", EnvTracesExporter: "none"}))
	if o.TracesURL != "" || o.MetricsURL != "http://c:4318/v1/metrics" {
		t.Fatalf("traces off: %+v", o)
	}
	if o := optionsFromEnv(env(nil)); o.TracesURL != "" || o.MetricsURL != "" {
		t.Fatalf("nothing set: %+v", o)
	}
}

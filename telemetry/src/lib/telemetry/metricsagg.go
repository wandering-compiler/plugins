package telemetry

import (
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"

	"github.com/wandering-compiler/sdk/go/lib/httpheader"
	"github.com/wandering-compiler/sdk/go/lib/metrics"
	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	syseventspb "github.com/wandering-compiler/sdk/go/pb/w17/sysevents"
)

// procKey is one process incarnation: a restarted replica (same instance,
// a new start) is another, so its predecessor's totals are not lost.
type procKey struct {
	service, instance, origin string
	start                     int64
}

type procMetrics struct {
	res  resource
	snap *syseventspb.MetricsSnapshot
}

// takeSnapshot keeps a process's snapshot when it is newer than the one
// kept: cumulative values, so the latest is the truth and a redelivered or
// late one changes nothing.
func (c *Exporter) takeSnapshot(h exporter.Header, ev *syseventspb.SystemEvent) {
	snap := ev.GetMetrics()
	if snap == nil {
		return
	}
	k := procKey{service: h.Service, instance: h.Instance, origin: ev.GetOrigin(), start: snap.GetStartUnixNano()}
	if p, ok := c.procs[k]; ok && p.snap.GetTimeUnixNano() >= snap.GetTimeUnixNano() {
		return
	}
	c.procs[k] = &procMetrics{res: resourceOf(h, ev.GetOrigin()), snap: snap}
}

// evictStale forgets the processes whose last snapshot is older than
// StaleAfter.
func (c *Exporter) evictStale(now time.Time) {
	cut := now.Add(-c.o.StaleAfter).UnixNano()
	for k, p := range c.procs {
		if p.snap.GetTimeUnixNano() < cut {
			delete(c.procs, k)
		}
	}
}

// derivedMetrics are the call durations the consumer derives from the
// call events, cumulative since it started.
type derivedMetrics struct {
	reg       *metrics.Registry
	rpc, http *metrics.Histogram
	// bound holds the series an event lands in, by what picks it: an
	// observation of a series seen before builds no attribute list and no
	// series key. Read and written under the consumer's lock (Consume).
	bound map[derivedKey]*metrics.BoundHistogram
}

// derivedKey is what picks a derived series: the HTTP edge's status,
// method and route, or the RPC's code and method.
type derivedKey struct {
	http          bool
	service       string
	code          uint32
	method, route string
}

// maxDerivedSeries bounds derivedMetrics.bound; past it, the map starts
// over (the series themselves stay in the registry).
const maxDerivedSeries = 4096

// The attribute the derived series carry their service under (the batch's
// service), taken out again on export.
const serviceAttr = "service"

func newDerived() *derivedMetrics {
	reg := metrics.NewRegistry()
	return &derivedMetrics{
		reg:  reg,
		rpc:  reg.Histogram("rpc.server.call.duration", "s", "Measures the duration of inbound RPC.", metrics.DurationBounds),
		http: reg.Histogram("http.server.request.duration", "s", "Duration of HTTP server requests.", metrics.DurationBounds),
	}
}

// observe counts one call event's duration, as many times as the event's
// weight says it stands for calls (SystemEvent.weight; absent is 1), so a
// sampled stream still reports the true call rate and distribution.
func (d *derivedMetrics) observe(service string, ev exporter.Event) {
	raw := ev.Raw()
	if raw.GetKind() != syseventspb.Kind_KIND_UNARY && raw.GetKind() != syseventspb.Kind_KIND_STREAM {
		return
	}
	secs := float64(raw.GetDurationNanos()) / 1e9
	d.series(service, ev).RecordN(secs, ev.Weight())
}

// series is the bound series of an event: looked up by what picks it, or
// made once with the attributes observe always gave it.
func (d *derivedMetrics) series(service string, ev exporter.Event) *metrics.BoundHistogram {
	raw := ev.Raw()
	var k derivedKey
	if edge := raw.GetEdge(); edge != nil && (edge.GetRoute() != "" || edge.GetHttpStatus() != 0) {
		k = derivedKey{http: true, service: service, code: edge.GetHttpStatus(), method: edge.GetHttpMethod(), route: edge.GetRoute()}
	} else {
		k = derivedKey{service: service, code: raw.GetCode(), method: ev.Method()}
	}
	if b, ok := d.bound[k]; ok {
		return b
	}
	b := d.bind(service, ev)
	if d.bound == nil || len(d.bound) >= maxDerivedSeries {
		d.bound = make(map[derivedKey]*metrics.BoundHistogram)
	}
	d.bound[k] = b
	return b
}

// bind is the series of an event, from its attributes.
func (d *derivedMetrics) bind(service string, ev exporter.Event) *metrics.BoundHistogram {
	raw := ev.Raw()
	if edge := raw.GetEdge(); edge != nil && (edge.GetRoute() != "" || edge.GetHttpStatus() != 0) {
		attrs := []metrics.Attr{
			metrics.A(serviceAttr, service),
			metrics.A("http.response.status_code", strconv.FormatUint(uint64(edge.GetHttpStatus()), 10)),
		}
		if edge.GetHttpMethod() != "" {
			attrs = append(attrs, metrics.A("http.request.method", edge.GetHttpMethod()))
		}
		if edge.GetRoute() != "" {
			attrs = append(attrs, metrics.A("http.route", edge.GetRoute()))
		}
		return d.http.With(attrs...)
	}
	svc, method := splitMethod(ev.Method())
	attrs := []metrics.Attr{
		metrics.A(serviceAttr, service),
		metrics.A("rpc.system", "grpc"),
		metrics.A("rpc.grpc.status_code", strconv.FormatUint(uint64(raw.GetCode()), 10)),
	}
	if ev.Method() != "" {
		attrs = append(attrs, metrics.A("rpc.service", svc), metrics.A("rpc.method", method))
	}
	return d.rpc.With(attrs...)
}

// metricsRequest is the ExportMetricsServiceRequest of every process's
// latest snapshot and the derived durations, encoded (`repeated
// ResourceMetrics resource_metrics = 1`); nil when there is nothing.
// The caller holds c.mu.
func (c *Exporter) metricsRequest() []byte {
	var out []byte
	keys := make([]procKey, 0, len(c.procs))
	for k := range c.procs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return procLess(keys[i], keys[j]) })
	for _, k := range keys {
		p := c.procs[k]
		ms := otlpMetrics(p.snap.GetSeries(), p.snap.GetStartUnixNano(), p.snap.GetTimeUnixNano())
		if len(ms) == 0 {
			continue
		}
		out = appendMessage(out, 1, &metricspb.ResourceMetrics{
			Resource:     p.res.proto(),
			ScopeMetrics: []*metricspb.ScopeMetrics{{Scope: &commonpb.InstrumentationScope{Name: ScopeName}, Metrics: ms}},
		})
	}
	// The derived durations, one resource per service.
	snap := c.derived.reg.Snapshot()
	byService := map[string][]*syseventspb.MetricSeries{}
	var services []string
	for _, s := range snap.GetSeries() {
		svc := s.GetAttributes()[serviceAttr]
		s = proto.Clone(s).(*syseventspb.MetricSeries)
		delete(s.GetAttributes(), serviceAttr)
		if _, ok := byService[svc]; !ok {
			services = append(services, svc)
		}
		byService[svc] = append(byService[svc], s)
	}
	sort.Strings(services)
	for _, svc := range services {
		out = appendMessage(out, 1, &metricspb.ResourceMetrics{
			Resource: resource{service: svc}.proto(),
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Scope:   &commonpb.InstrumentationScope{Name: ScopeName},
				Metrics: otlpMetrics(byService[svc], c.start.UnixNano(), snap.GetTimeUnixNano()),
			}},
		})
	}
	return out
}

func procLess(a, b procKey) bool {
	if a.service != b.service {
		return a.service < b.service
	}
	if a.instance != b.instance {
		return a.instance < b.instance
	}
	if a.origin != b.origin {
		return a.origin < b.origin
	}
	return a.start < b.start
}

// otlpMetrics converts series to OTLP metrics, one per name, cumulative.
func otlpMetrics(series []*syseventspb.MetricSeries, start, now int64) []*metricspb.Metric {
	var order []string
	by := map[string]*metricspb.Metric{}
	st, t := uint64(max(start, 0)), uint64(max(now, 0)) //nolint:gosec // G115: clamped at 0.
	for _, s := range series {
		m := by[s.GetName()]
		if m == nil {
			m = &metricspb.Metric{Name: s.GetName(), Unit: s.GetUnit(), Description: s.GetDescription()}
			switch s.GetKind() {
			case metrics.KindCounter:
				m.Data = &metricspb.Metric_Sum{Sum: &metricspb.Sum{IsMonotonic: true, AggregationTemporality: metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE}}
			case metrics.KindHistogram:
				m.Data = &metricspb.Metric_Histogram{Histogram: &metricspb.Histogram{AggregationTemporality: metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE}}
			case metrics.KindGauge:
				m.Data = &metricspb.Metric_Gauge{Gauge: &metricspb.Gauge{}}
			default:
				continue
			}
			by[s.GetName()] = m
			order = append(order, s.GetName())
		}
		attrs := sortedStrs(s.GetAttributes())
		switch d := m.GetData().(type) {
		case *metricspb.Metric_Sum:
			d.Sum.DataPoints = append(d.Sum.DataPoints, numberPoint(s, attrs, st, t))
		case *metricspb.Metric_Gauge:
			d.Gauge.DataPoints = append(d.Gauge.DataPoints, numberPoint(s, attrs, st, t))
		case *metricspb.Metric_Histogram:
			h := s.GetHistogram()
			sum := h.GetSum()
			d.Histogram.DataPoints = append(d.Histogram.DataPoints, &metricspb.HistogramDataPoint{
				Attributes: attrs, StartTimeUnixNano: st, TimeUnixNano: t,
				Count: h.GetCount(), Sum: &sum, BucketCounts: slices.Clone(h.GetBucketCounts()), ExplicitBounds: slices.Clone(h.GetBounds()),
			})
		}
	}
	out := make([]*metricspb.Metric, 0, len(order))
	for _, n := range order {
		out = append(out, by[n])
	}
	return out
}

func numberPoint(s *syseventspb.MetricSeries, attrs []*commonpb.KeyValue, st, t uint64) *metricspb.NumberDataPoint {
	p := &metricspb.NumberDataPoint{Attributes: attrs, StartTimeUnixNano: st, TimeUnixNano: t}
	switch v := s.GetValue().(type) {
	case *syseventspb.MetricSeries_IntValue:
		p.Value = &metricspb.NumberDataPoint_AsInt{AsInt: v.IntValue}
	case *syseventspb.MetricSeries_DoubleValue:
		p.Value = &metricspb.NumberDataPoint_AsDouble{AsDouble: v.DoubleValue}
	}
	return p
}

// Handler serves every series the consumer holds in the Prometheus text
// format: counters and histograms summed over the instances of a service
// (labelled `service`, and `origin` when the node is named), gauges per
// `instance`, and the derived durations per `service`. A series' own
// attribute named like one of those labels is kept as `exported_<name>`
// when it differs. See the package doc for how replicas add up.
func (c *Exporter) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header()[httpheader.ContentType] = []string{metrics.ContentType}
		_ = metrics.WriteText(w, c.PromSeries())
	})
}

// PromSeries are the series [Exporter.Handler] renders.
func (c *Exporter) PromSeries() []*syseventspb.MetricSeries {
	c.mu.Lock()
	defer c.mu.Unlock()
	type acc struct {
		s      *syseventspb.MetricSeries
		bounds string
	}
	var order []string
	sums := map[string]*acc{}
	keys := make([]procKey, 0, len(c.procs))
	for k := range c.procs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return procLess(keys[i], keys[j]) })
	for _, k := range keys {
		p := c.procs[k]
		for _, s := range p.snap.GetSeries() {
			labels := map[string]string{}
			for ak, av := range s.GetAttributes() {
				labels[ak] = av
			}
			setLabel(labels, "service", p.res.service)
			if p.res.origin != "" {
				setLabel(labels, "origin", p.res.origin)
			}
			if s.GetKind() == metrics.KindGauge {
				setLabel(labels, "instance", p.res.instance)
			}
			bounds := ""
			if h := s.GetHistogram(); h != nil {
				bounds = fmtBounds(h.GetBounds())
			}
			key := s.GetName() + "\x00" + s.GetKind().String() + "\x00" + labelKey(labels) + "\x00" + bounds
			a, ok := sums[key]
			if !ok {
				ns := &syseventspb.MetricSeries{Name: s.GetName(), Unit: s.GetUnit(), Description: s.GetDescription(), Kind: s.GetKind(), Attributes: labels}
				switch v := s.GetValue().(type) {
				case *syseventspb.MetricSeries_Histogram:
					ns.Value = &syseventspb.MetricSeries_Histogram{Histogram: proto.Clone(v.Histogram).(*syseventspb.HistogramData)}
				default:
					ns.Value = s.GetValue()
				}
				sums[key] = &acc{s: ns, bounds: bounds}
				order = append(order, key)
				continue
			}
			switch s.GetKind() {
			case metrics.KindGauge:
				// Per instance: one value each, the latest process wins.
				a.s.Value = s.GetValue()
			case metrics.KindCounter:
				switch v := s.GetValue().(type) {
				case *syseventspb.MetricSeries_IntValue:
					a.s.Value = &syseventspb.MetricSeries_IntValue{IntValue: a.s.GetIntValue() + v.IntValue}
				case *syseventspb.MetricSeries_DoubleValue:
					a.s.Value = &syseventspb.MetricSeries_DoubleValue{DoubleValue: a.s.GetDoubleValue() + v.DoubleValue}
				}
			case metrics.KindHistogram:
				h, add := a.s.GetHistogram(), s.GetHistogram()
				counts := h.GetBucketCounts()
				for i := range counts {
					if i < len(add.GetBucketCounts()) {
						counts[i] += add.GetBucketCounts()[i]
					}
				}
				h.Sum += add.GetSum()
				h.Count += add.GetCount()
			}
		}
	}
	out := make([]*syseventspb.MetricSeries, 0, len(order))
	for _, k := range order {
		out = append(out, sums[k].s)
	}
	return append(out, c.derived.reg.Snapshot().GetSeries()...)
}

// setLabel sets a label the consumer adds, keeping a series' own
// attribute of that name, when it differs, as exported_<name>.
func setLabel(labels map[string]string, k, v string) {
	if old, ok := labels[k]; ok && old != v {
		labels["exported_"+k] = old
	}
	labels[k] = v
}

func labelKey(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(0)
		b.WriteString(m[k])
		b.WriteByte(1)
	}
	return b.String()
}

func fmtBounds(bs []float64) string {
	parts := make([]string, len(bs))
	for i, b := range bs {
		parts[i] = strconv.FormatFloat(b, 'g', -1, 64)
	}
	return strings.Join(parts, ",")
}

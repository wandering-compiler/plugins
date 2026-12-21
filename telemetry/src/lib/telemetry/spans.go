package telemetry

import (
	"sort"
	"strings"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	syseventspb "github.com/wandering-compiler/sdk/go/pb/w17/sysevents"
)

// ScopeName is the instrumentation scope of every span and derived metric
// the exporter exports: the w17 system events the spans and durations are
// made from (kept from when the SDK exported them, so a dashboard's queries
// on it go on working).
const ScopeName = "github.com/wandering-compiler/sdk/go/lib/sysevents"

// resource identifies the process (and node) an event came from: the OTLP
// resource its span is exported under.
type resource struct {
	service, instance, origin, environment, version string
}

func resourceOf(h exporter.Header, origin string) resource {
	return resource{service: h.Service, instance: h.Instance, origin: origin, environment: h.Environment, version: h.ServiceVersion}
}

func (r resource) proto() *resourcepb.Resource {
	attrs := []*commonpb.KeyValue{str("service.name", r.service)}
	if r.instance != "" {
		attrs = append(attrs, str("service.instance.id", r.instance))
	}
	if r.origin != "" {
		attrs = append(attrs, str("w17.origin", r.origin))
	}
	if r.environment != "" {
		attrs = append(attrs, str("deployment.environment.name", r.environment))
	}
	if r.version != "" {
		attrs = append(attrs, str("service.version", r.version))
	}
	return &resourcepb.Resource{Attributes: attrs}
}

type pendingSpan struct {
	res  resource
	span *tracepb.Span
}

// spanOf is the OTLP span of a call or outbound event.
func spanOf(ev exporter.Event) *tracepb.Span {
	raw := ev.Raw()
	start := uint64(max(raw.GetStartUnixNano(), 0))       //nolint:gosec // G115: clamped at 0.
	end := start + uint64(max(raw.GetDurationNanos(), 0)) //nolint:gosec // G115: clamped at 0.
	s := &tracepb.Span{
		TraceId:           raw.GetTraceId(),
		SpanId:            raw.GetSpanId(),
		ParentSpanId:      raw.GetParentSpanId(),
		StartTimeUnixNano: start,
		EndTimeUnixNano:   end,
		Kind:              tracepb.Span_SPAN_KIND_SERVER,
	}
	if raw.GetOrigin() != "" {
		s.Attributes = append(s.Attributes, str("w17.origin", raw.GetOrigin()))
	}
	code := codes.Code(raw.GetCode())
	if out := raw.GetOutbound(); raw.GetKind() == syseventspb.Kind_KIND_CLIENT {
		s.Kind = tracepb.Span_SPAN_KIND_CLIENT
		s.Name = out.GetName()
		if s.GetName() == "" {
			s.Name = strings.TrimSpace(out.GetPeer() + " " + out.GetMethod() + " " + out.GetUrlTemplate())
		}
		s.Attributes = append(s.Attributes, str("peer.service", out.GetPeer()))
		if out.GetMethod() != "" {
			s.Attributes = append(s.Attributes, str("http.request.method", out.GetMethod()))
		}
		if out.GetUrlTemplate() != "" {
			s.Attributes = append(s.Attributes, str("url.template", out.GetUrlTemplate()))
		}
		if out.GetServerAddress() != "" {
			s.Attributes = append(s.Attributes, str("server.address", out.GetServerAddress()))
		}
		if out.GetHttpStatus() != 0 {
			s.Attributes = append(s.Attributes, num("http.response.status_code", int64(out.GetHttpStatus())))
		}
		if out.GetAttempts() != 0 {
			s.Attributes = append(s.Attributes, num("w17.outbound.attempts", int64(out.GetAttempts())))
		}
		s.Attributes = append(s.Attributes, sortedStrs(out.GetAttributes())...)
		for _, n := range out.GetNotes() {
			s.Events = append(s.Events, &tracepb.Span_Event{
				Name:         n.GetName(),
				TimeUnixNano: uint64(max(n.GetTimeUnixNano(), 0)), //nolint:gosec // G115: clamped at 0.
				Attributes:   sortedStrs(n.GetAttrs()),
			})
		}
		if code != codes.OK {
			s.Status = &tracepb.Status{Code: tracepb.Status_STATUS_CODE_ERROR, Message: raw.GetError()}
		}
		return s
	}

	edge := raw.GetEdge()
	service, method := splitMethod(ev.Method())
	if ev.Method() != "" {
		s.Attributes = append(s.Attributes,
			str("rpc.system", "grpc"),
			str("rpc.service", service),
			str("rpc.method", method),
		)
	}
	s.Attributes = append(s.Attributes, num("rpc.grpc.status_code", int64(code)))
	if raw.GetKind() == syseventspb.Kind_KIND_STREAM {
		s.Attributes = append(s.Attributes,
			num("w17.messages_in", int64(raw.GetMessagesIn())),
			num("w17.messages_out", int64(raw.GetMessagesOut())),
		)
	}
	switch {
	case edge != nil && edge.GetRoute() != "" || edge != nil && edge.GetHttpStatus() != 0:
		// An HTTP edge: named by its route, failed only when it answered
		// a server error (a 4xx is the client's, OTel's convention).
		s.Name = strings.TrimSpace(edge.GetHttpMethod() + " " + edge.GetRoute())
		if s.GetName() == "" {
			s.Name = "HTTP"
		}
		if edge.GetRoute() != "" {
			s.Attributes = append(s.Attributes, str("http.route", edge.GetRoute()))
		}
		if edge.GetHttpMethod() != "" {
			s.Attributes = append(s.Attributes, str("http.request.method", edge.GetHttpMethod()))
		}
		s.Attributes = append(s.Attributes, num("http.response.status_code", int64(edge.GetHttpStatus())))
		if edge.GetHttpStatus() >= 500 {
			s.Status = &tracepb.Status{Code: tracepb.Status_STATUS_CODE_ERROR, Message: raw.GetError()}
		}
	default:
		s.Name = strings.TrimPrefix(ev.Method(), "/")
		if s.GetName() == "" {
			s.Name = "rpc"
		}
		if serverError(code) {
			s.Status = &tracepb.Status{Code: tracepb.Status_STATUS_CODE_ERROR, Message: raw.GetError()}
		}
	}
	if edge != nil {
		if c := edge.GetClient(); c != nil {
			if c.GetIp() != "" {
				s.Attributes = append(s.Attributes, str("client.address", c.GetIp()))
			}
			if c.GetUserAgent() != "" {
				s.Attributes = append(s.Attributes, str("user_agent.original", c.GetUserAgent()))
			}
		}
		if edge.GetRequestId() != "" {
			s.Attributes = append(s.Attributes, str("w17.request_id", edge.GetRequestId()))
		}
		if edge.GetRefused() {
			s.Attributes = append(s.Attributes, &commonpb.KeyValue{Key: "w17.refused", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: true}}})
		}
	}
	return s
}

// serverError is a gRPC code OTel's conventions count as a server span's
// error.
func serverError(c codes.Code) bool {
	switch c {
	case codes.Unknown, codes.DeadlineExceeded, codes.Unimplemented, codes.Internal, codes.Unavailable, codes.DataLoss:
		return true
	}
	return false
}

// splitMethod splits `/pkg.Service/Method`.
func splitMethod(full string) (service, method string) {
	full = strings.TrimPrefix(full, "/")
	if i := strings.LastIndexByte(full, '/'); i >= 0 {
		return full[:i], full[i+1:]
	}
	return "", full
}

func str(k, v string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}}}
}

func num(k string, v int64) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: v}}}
}

func sortedStrs(m map[string]string) []*commonpb.KeyValue {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*commonpb.KeyValue, len(keys))
	for i, k := range keys {
		out[i] = str(k, m[k])
	}
	return out
}

// tracesRequest is an ExportTraceServiceRequest of spans, one
// ResourceSpans per resource, encoded: the request message is
// `repeated ResourceSpans resource_spans = 1`, written here field by field
// so the OTLP collector service packages (and their gRPC gateway) are not
// linked.
func tracesRequest(spans []*pendingSpan) []byte {
	var order []resource
	by := map[resource][]*tracepb.Span{}
	for _, p := range spans {
		if _, ok := by[p.res]; !ok {
			order = append(order, p.res)
		}
		by[p.res] = append(by[p.res], p.span)
	}
	var out []byte
	for _, r := range order {
		rs := &tracepb.ResourceSpans{
			Resource:   r.proto(),
			ScopeSpans: []*tracepb.ScopeSpans{{Scope: &commonpb.InstrumentationScope{Name: ScopeName}, Spans: by[r]}},
		}
		out = appendMessage(out, 1, rs)
	}
	return out
}

// appendMessage appends m as field num of the message being built.
func appendMessage(b []byte, num protowire.Number, m proto.Message) []byte {
	enc, err := proto.Marshal(m)
	if err != nil {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, enc)
}

// dedup remembers the last n (trace_id, span_id) pairs.
type dedup struct {
	set  map[[24]byte]struct{}
	ring [][24]byte
	next int
}

func newDedup(n int) dedup {
	return dedup{set: make(map[[24]byte]struct{}, n), ring: make([][24]byte, 0, n)}
}

// add reports whether the pair is new, remembering it. An event without
// ids is always new.
func (d *dedup) add(traceID, spanID []byte) bool {
	if len(traceID) == 0 && len(spanID) == 0 {
		return true
	}
	var k [24]byte
	copy(k[:16], traceID)
	copy(k[16:], spanID)
	if _, ok := d.set[k]; ok {
		return false
	}
	if len(d.ring) < cap(d.ring) {
		d.ring = append(d.ring, k)
	} else {
		delete(d.set, d.ring[d.next])
		d.ring[d.next] = k
		d.next = (d.next + 1) % len(d.ring)
	}
	d.set[k] = struct{}{}
	return true
}

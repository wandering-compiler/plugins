package telemetry

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc/codes"

	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	syseventspb "github.com/wandering-compiler/sdk/go/pb/w17/sysevents"
)

var gw1 = exporter.Header{Service: "app-gateway", Instance: "gw-1"}

// tidWith is a trace id whose lower 56 bits are r.
func tidWith(r uint64) [16]byte {
	var t [16]byte
	t[0] = 0xab
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], r)
	copy(t[9:], b[1:])
	return t
}

func callEv(tid [16]byte, span byte, origin string, code codes.Code, dur time.Duration, chain ...string) exporter.Event {
	raw := &syseventspb.SystemEvent{
		Kind: syseventspb.Kind_KIND_UNARY, TraceId: tid[:], SpanId: []byte{span, 0, 0, 0, 0, 0, 0, 1},
		Origin: origin, Chain: chain, Code: uint32(code), DurationNanos: int64(dur),
	}
	if len(chain) == 0 && (origin == "rest" || origin == "mcp") {
		raw.Edge = &syseventspb.Edge{Route: "/r", HttpStatus: 200}
	}
	return exporter.NewEvent(raw, "/app.v1.S/M", nil, nil)
}

func pend(ev exporter.Event) *pendingSpan {
	return &pendingSpan{span: &tracepb.Span{SpanId: ev.Raw().GetSpanId()}}
}

// clock is a test clock.
type clock struct{ t time.Time }

func (c *clock) add(d time.Duration) time.Time { c.t = c.t.Add(d); return c.t }

func TestThreshold(t *testing.T) {
	for p, want := range map[float64]string{1: "0", 0.5: "8", 0.25: "c", 0.75: "4"} {
		if got := thresholdHex(p); got != want {
			t.Errorf("thresholdHex(%v) = %s, want %s", p, got, want)
		}
	}
	if !strings.HasPrefix(thresholdHex(0.1), "e666666666666") {
		t.Errorf("thresholdHex(0.1) = %s", thresholdHex(0.1))
	}
	// R >= T keeps: the boundary for p = 1/2 is 2^55.
	if !consistentKeep(tidWith(1<<55), 0.5) || consistentKeep(tidWith(1<<55-1), 0.5) {
		t.Error("the consistent rule's boundary")
	}
	if !consistentKeep(tidWith(0), 1) || consistentKeep(tidWith(1<<56-1), 0) {
		t.Error("p = 1 keeps all, p = 0 none")
	}
}

// Below the threshold nothing waits: an inner span is exported at once, and
// its root follows the decision.
func TestSampling_BelowTheThresholdEverythingIsKeptAtOnce(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	s := newSampler(Sampling{Threshold: 50}, 100)
	for i := range 200 {
		tid := tidWith(uint64(i) * 7919)
		now := c.add(100 * time.Millisecond) // 10 roots/s
		inner := callEv(tid, 2, "storage", codes.OK, time.Millisecond, "rest")
		if got := s.route(now, exporter.Header{Service: "st"}, inner, pend(inner)); len(got) != 1 {
			t.Fatalf("trace %d: the inner span waited (%d)", i, len(got))
		}
		root := callEv(tid, 1, "rest", codes.OK, 2*time.Millisecond)
		got := s.route(now, gw1, root, pend(root))
		if len(got) != 1 || got[0].span.GetTraceState() != "" {
			t.Fatalf("trace %d: root %v", i, got)
		}
	}
	if s.heldSpans != 0 {
		t.Errorf("%d spans held", s.heldSpans)
	}
}

// Above the threshold a trace is kept whole or not at all, decided by its
// root, and about the threshold's rate of traces is kept; each kept span
// carries the trace state that names its probability.
func TestSampling_AboveTheThresholdKeepsAboutTheThresholdWholeTraces(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	s := newSampler(Sampling{Threshold: 50}, 1<<20)
	rng := rand.New(rand.NewPCG(1, 2))
	kept, total := 0, 0
	const rate = 500 // roots per second
	for i := range 20 * rate {
		now := c.add(time.Second / rate)
		var tid [16]byte
		binary.BigEndian.PutUint64(tid[:8], rng.Uint64())
		binary.BigEndian.PutUint64(tid[8:], rng.Uint64())
		inner := callEv(tid, 2, "storage", codes.OK, time.Millisecond, "rest")
		if got := s.route(now, exporter.Header{Service: "st"}, inner, pend(inner)); len(got) != 0 && i > 10*rate {
			t.Fatalf("trace %d: the inner span was exported before its root decided", i)
		}
		root := callEv(tid, 1, "rest", codes.OK, 2*time.Millisecond)
		got := s.route(now, gw1, root, pend(root))
		if i < 10*rate {
			continue // the window fills
		}
		total++
		switch len(got) {
		case 0:
		case 2:
			kept++
			for _, p := range got {
				if !strings.HasPrefix(p.span.GetTraceState(), "ot=th:") {
					t.Fatalf("a kept span of a sampled trace carries %q", p.span.GetTraceState())
				}
			}
		default:
			t.Fatalf("trace %d: %d of its 2 spans kept — not whole", i, len(got))
		}
	}
	if share := float64(kept) / float64(total); share < 0.07 || share > 0.13 {
		t.Errorf("kept %d of %d traces (%.3f), want about 50/500", kept, total, share)
	}
	if s.heldSpans != 0 {
		t.Errorf("%d spans still held", s.heldSpans)
	}
}

// overloaded is a sampler whose instance runs at 10× its threshold, and the
// clock it ran on.
func overloaded(t *testing.T) (*sampler, *clock) {
	t.Helper()
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	s := newSampler(Sampling{Threshold: 10, Hold: 5 * time.Second}, 1000)
	for i := range 2000 {
		tid := tidWith(uint64(i))
		tid[0] = 0x01 // not one of the tests' traces
		root := callEv(tid, 1, "rest", codes.OK, time.Millisecond)
		s.route(c.add(10*time.Millisecond), gw1, root, pend(root)) // 100/s
	}
	return s, c
}

// An error or a slow call keeps its whole trace, also one the probability
// drops — without a trace state, since its probability did not keep it.
func TestSampling_ErrorsAndSlowCallsKeepTheTrace(t *testing.T) {
	s, c := overloaded(t)
	drop := tidWith(1) // R tiny: dropped by any p < 1
	inner := callEv(drop, 2, "storage", codes.OK, time.Millisecond, "rest")
	if got := s.route(c.add(time.Millisecond), exporter.Header{Service: "st"}, inner, pend(inner)); len(got) != 0 {
		t.Fatal("held span exported")
	}
	root := callEv(drop, 1, "rest", codes.Internal, time.Millisecond)
	got := s.route(c.add(time.Millisecond), gw1, root, pend(root))
	if len(got) != 2 || got[0].span.GetTraceState() != "" {
		t.Fatalf("a failed root kept %v", got)
	}

	slow := tidWith(2)
	in := callEv(slow, 2, "storage", codes.OK, 2*time.Second, "rest")
	s.route(c.add(time.Millisecond), exporter.Header{Service: "st"}, in, pend(in))
	r := callEv(slow, 1, "rest", codes.OK, 3*time.Second)
	if got := s.route(c.add(time.Millisecond), gw1, r, pend(r)); len(got) != 2 {
		t.Fatalf("a slow trace kept %d spans", len(got))
	}

	// An ordinary trace the probability drops: none of it.
	plain := tidWith(3)
	in = callEv(plain, 2, "storage", codes.OK, time.Millisecond, "rest")
	s.route(c.add(time.Millisecond), exporter.Header{Service: "st"}, in, pend(in))
	r = callEv(plain, 1, "rest", codes.OK, time.Millisecond)
	if got := s.route(c.add(time.Millisecond), gw1, r, pend(r)); len(got) != 0 {
		t.Fatalf("a dropped trace exported %d spans", len(got))
	}
	// Late: an ordinary span of it follows the drop; an error is kept alone.
	late := callEv(plain, 3, "business", codes.OK, time.Millisecond, "rest")
	if got := s.route(c.add(time.Millisecond), exporter.Header{Service: "biz"}, late, pend(late)); len(got) != 0 {
		t.Error("a late span of a dropped trace was exported")
	}
	lateErr := callEv(plain, 4, "business", codes.Unavailable, time.Millisecond, "rest")
	if got := s.route(c.add(time.Millisecond), exporter.Header{Service: "biz"}, lateErr, pend(lateErr)); len(got) != 1 {
		t.Error("a late error of a dropped trace was not exported")
	}
	// A client error (4xx-like gRPC code) does not force.
	ce := tidWith(4)
	r = callEv(ce, 1, "rest", codes.NotFound, time.Millisecond)
	if got := s.route(c.add(time.Millisecond), gw1, r, pend(r)); len(got) != 0 {
		t.Error("NotFound kept its trace")
	}
}

// A trace whose root never arrives is decided after Hold with the lowest
// probability seen; a full hold buffer decides its oldest trace at once.
func TestSampling_NoRootIsDecidedAfterTheHold(t *testing.T) {
	s, c := overloaded(t)
	keep, drop := tidWith(1<<56-1), tidWith(1)
	for _, tid := range [][16]byte{keep, drop} {
		in := callEv(tid, 2, "storage", codes.OK, time.Millisecond)
		s.route(c.add(time.Millisecond), exporter.Header{Service: "st"}, in, pend(in))
	}
	if got := s.expire(c.add(time.Second)); len(got) != 0 {
		t.Fatalf("decided before the hold: %d", len(got))
	}
	got := s.expire(c.add(5 * time.Second))
	if len(got) != 1 || string(got[0].span.GetSpanId()[:1]) != "\x02" {
		t.Fatalf("expired: %v", got)
	}
	if s.heldSpans != 0 || len(s.held) != 0 {
		t.Error("still held")
	}

	small := newSampler(Sampling{Threshold: 10}, 2)
	for i := range 2000 {
		tid := tidWith(uint64(i))
		tid[0] = 0x01
		root := callEv(tid, 1, "rest", codes.OK, time.Millisecond)
		small.route(c.add(10*time.Millisecond), gw1, root, pend(root))
	}
	for i := range 3 {
		in := callEv(tidWith(1<<56-1-uint64(i)), 2, "storage", codes.OK, time.Millisecond)
		got := small.route(c.add(time.Millisecond), exporter.Header{Service: "st"}, in, pend(in))
		if i == 2 && len(got) != 1 {
			t.Fatalf("a full hold buffer did not decide its oldest trace: %v", got)
		}
	}
	if small.heldSpans != 2 {
		t.Errorf("%d held, want 2", small.heldSpans)
	}
	if got := small.drain(); len(got) != 2 || small.heldSpans != 0 {
		t.Errorf("drain: %d, %d left", len(got), small.heldSpans)
	}
}

func TestSampling_FixedRatio(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	all := newSampler(Sampling{Ratio: 1, RatioSet: true, Threshold: 1}, 10)
	in := callEv(tidWith(1), 2, "storage", codes.OK, time.Millisecond, "rest")
	if got := all.route(c.add(time.Millisecond), exporter.Header{}, in, pend(in)); len(got) != 1 {
		t.Error("ratio 1 held a span")
	}
	none := newSampler(Sampling{Ratio: 0, RatioSet: true}, 10)
	for i, code := range []codes.Code{codes.OK, codes.Internal} {
		tid := tidWith(1<<56 - 1)
		tid[0] = byte(i)
		r := callEv(tid, 1, "rest", code, time.Millisecond)
		got := none.route(c.add(time.Millisecond), gw1, r, pend(r))
		if (code == codes.OK) != (len(got) == 0) {
			t.Errorf("ratio 0, %s: %d spans", code, len(got))
		}
	}
	half := newSampler(Sampling{Ratio: 0.5, RatioSet: true}, 10)
	r := callEv(tidWith(1<<55), 1, "rest", codes.OK, time.Millisecond)
	if got := half.route(c.add(time.Millisecond), gw1, r, pend(r)); len(got) != 1 || got[0].span.GetTraceState() != "ot=th:8" {
		t.Errorf("ratio 1/2: %v", got)
	}
}

func TestIsRoot(t *testing.T) {
	tid := tidWith(1)
	cases := []struct {
		ev   exporter.Event
		want bool
	}{
		{callEv(tid, 1, "rest", codes.OK, 0), true},
		{callEv(tid, 1, "rpc", codes.OK, 0), true},
		{callEv(tid, 1, "storage", codes.OK, 0), false},
		{callEv(tid, 1, "storage", codes.OK, 0, "rest"), false},
		{exporter.NewEvent(&syseventspb.SystemEvent{Kind: syseventspb.Kind_KIND_CLIENT, Origin: "rest"}, "", nil, nil), false},
	}
	for i, c := range cases {
		if got := isRoot(c.ev.Raw()); got != c.want {
			t.Errorf("%d: isRoot = %v", i, got)
		}
	}
}

// End to end: a sampled-out trace exports no span, yet every one of its
// calls is counted in the derived durations — the metrics are exact.
func TestSampling_MetricsCountEveryCall(t *testing.T) {
	c, rc := newConsumer(t, Options{Sampling: Sampling{Ratio: 0, RatioSet: true}})
	for _, b := range traceBatches() {
		for _, ev := range b.Events {
			raw := ev.Raw()
			raw.Code = uint32(codes.OK) // no error forces the trace
			if out := raw.GetOutbound(); out != nil {
				out.HttpStatus = 200
			}
		}
		_ = c.Consume(context.Background(), b)
	}
	closeC(t, c)
	if n := len(rc.spans()); n != 0 {
		t.Fatalf("%d spans of a sampled-out trace exported", n)
	}
	if h := findDerived(c, "http.server.request.duration"); h == nil || h.GetHistogram().GetCount() != 1 {
		t.Fatalf("derived http duration: %v", h)
	}
	if h := findDerived(c, "rpc.server.call.duration"); h == nil || h.GetHistogram().GetCount() != 1 {
		t.Fatalf("derived rpc duration: %v", h)
	}
}

// weightOf is how many calls a backend counts an exported span as: 1/p
// for the threshold of its trace state, 1 without one.
func weightOf(t *testing.T, state string) float64 {
	t.Helper()
	th, ok := strings.CutPrefix(state, "ot=th:")
	if !ok {
		return 1
	}
	th += strings.Repeat("0", 14-len(th))
	v, err := strconv.ParseUint(th, 16, 64)
	if err != nil {
		t.Fatalf("trace state %q: %v", state, err)
	}
	return 1 / (1 - float64(v)/(1<<56))
}

// A backend that scales each span by its threshold's 1/p estimates the
// true number of calls: a forced trace (an error, a slow call), kept
// whatever p says, carries no threshold even when p alone would have kept
// it — nor does a late error of a trace p kept — or it would be counted 1/p
// times.
func TestSampling_SpanWeightsEstimateTheCalls(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	s := newSampler(Sampling{Ratio: 0.1, RatioSet: true}, 1<<20)
	rng := rand.New(rand.NewPCG(3, 4))
	newTid := func() [16]byte {
		var tid [16]byte
		binary.BigEndian.PutUint64(tid[:8], rng.Uint64())
		binary.BigEndian.PutUint64(tid[8:], rng.Uint64())
		return tid
	}
	const n = 20000
	var roots, lateErrs float64
	lateN := 0
	for i := range n {
		tid := newTid()
		code := codes.OK
		if i%10 < 3 {
			code = codes.Internal // 30% of the traces fail
		}
		root := callEv(tid, 1, "rest", code, time.Millisecond)
		for _, p := range s.route(c.add(time.Millisecond), gw1, root, pend(root)) {
			roots += weightOf(t, p.span.GetTraceState())
		}
		if code == codes.OK && i%4 == 0 {
			// A late error of a trace already decided.
			lateN++
			late := callEv(tid, 3, "business", codes.Unavailable, time.Millisecond, "rest")
			for _, p := range s.route(c.add(time.Millisecond), exporter.Header{Service: "biz"}, late, pend(late)) {
				lateErrs += weightOf(t, p.span.GetTraceState())
			}
		}
	}
	if roots < 0.95*n || roots > 1.05*n {
		t.Errorf("the spans' weights estimate %.0f calls of %d", roots, n)
	}
	if lateErrs < 0.95*float64(lateN) || lateErrs > 1.05*float64(lateN) {
		t.Errorf("the late errors' weights estimate %.0f of %d", lateErrs, lateN)
	}
}

// A full hold buffer decides its traces in the order they were first held,
// the oldest first, skipping the ones their root already released; and
// expire decides from the same end.
func TestSampling_HoldEvictsInFirstSeenOrder(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	s := newSampler(Sampling{Ratio: 0.5, RatioSet: true, Hold: time.Hour}, 3)
	tids := make([][16]byte, 8)
	for i := range tids {
		tids[i] = tidWith(1<<56 - 1 - uint64(i)) // kept by p = 1/2
	}
	inner := func(i int) []*pendingSpan {
		ev := callEv(tids[i], byte(10+i), "storage", codes.OK, time.Millisecond, "rest")
		return s.route(c.add(time.Millisecond), exporter.Header{Service: "st"}, ev, pend(ev))
	}
	for i := range 3 {
		if got := inner(i); len(got) != 0 {
			t.Fatalf("trace %d: exported before the buffer filled", i)
		}
	}
	// Trace 1's root releases it.
	r := callEv(tids[1], 1, "rest", codes.OK, time.Millisecond)
	if got := s.route(c.add(time.Millisecond), gw1, r, pend(r)); len(got) != 2 {
		t.Fatalf("trace 1's root: %d spans", len(got))
	}
	var evicted []byte
	for i := 3; i < 8; i++ {
		for _, p := range inner(i) {
			evicted = append(evicted, p.span.GetSpanId()[0]-10)
		}
	}
	// Held: 0, 2, then 3..7 one by one past 3 spans: 0, 2, 3, 4 go.
	if string(evicted) != "\x00\x02\x03\x04" {
		t.Fatalf("evicted %v, want [0 2 3 4]", evicted)
	}
	got := s.expire(c.add(2 * time.Hour))
	if len(got) != 3 || got[0].span.GetSpanId()[0] != 15 || got[2].span.GetSpanId()[0] != 17 {
		t.Fatalf("expired %d spans, want traces 5, 6, 7 in order", len(got))
	}
	if s.heldSpans != 0 || len(s.held) != 0 {
		t.Errorf("still held: %d", s.heldSpans)
	}
}

// Evicting from a full hold buffer costs the same whatever its size: it no
// longer scans the held traces under the exporter's lock.
func BenchmarkHoldEviction(b *testing.B) {
	for _, size := range []int{1 << 10, 1 << 14} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			c := &clock{t: time.Unix(1_800_000_000, 0)}
			s := newSampler(Sampling{Ratio: 0.5, RatioSet: true, Hold: time.Hour}, size)
			h := exporter.Header{Service: "st"}
			evs := make([]exporter.Event, 4096)
			for i := range evs {
				evs[i] = callEv(tidWith(uint64(i)+1), 2, "storage", codes.OK, time.Millisecond, "rest")
			}
			for i := range size {
				var tid [16]byte
				binary.BigEndian.PutUint64(tid[:8], uint64(i)+1<<40)
				ev := callEv(tid, 2, "storage", codes.OK, time.Millisecond, "rest")
				s.route(c.add(time.Microsecond), h, ev, pend(ev))
			}
			b.ResetTimer()
			for i := range b.N {
				var tid [16]byte
				binary.BigEndian.PutUint64(tid[:8], uint64(i)+1<<50)
				ev := evs[i%len(evs)]
				ev.Raw().TraceId = tid[:]
				s.route(c.add(time.Microsecond), h, ev, pend(ev))
			}
		})
	}
}

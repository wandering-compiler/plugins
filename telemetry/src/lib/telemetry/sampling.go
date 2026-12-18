package telemetry

import (
	"fmt"
	"math"
	"strings"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	syseventspb "github.com/wandering-compiler/sdk/go/pb/w17/sysevents"
)

// # Sampling
//
// Sampling decides which traces' SPANS are exported; nothing else. Every
// call event still reaches the exporter (the recorders never sample: the
// marketing and audit exporters read every call) and every one is counted
// in the derived durations, so the metrics are exact whatever is sampled.
//
// Off in effect by default: below the threshold every trace is kept.
//
//   - Once per trace, by its EDGE: a trace is decided when its root event
//     arrives — the gateway call the request entered by (an event with an
//     edge part, or of an edge origin, and no chain). The root ends after
//     the calls it made, so it arrives last; the trace's other events wait
//     for it in a bounded hold buffer, at most Hold.
//   - Probability: Ratio when set, else automatic — p = Threshold / r, at
//     most 1, where r is the rate of root events (counted by their weight)
//     of the instance that recorded the root (the batch's service and
//     instance) over the last Window. Each gateway replica so keeps roughly
//     Threshold traces a second, whatever the number of replicas.
//   - Consistent: the decision is a function of the trace id and p
//     (OpenTelemetry's consistent probability sampling: R, the trace id's
//     lower 56 bits, is kept when R >= T = round((1-p)·2^56)), so every
//     replica deciding the same trace with the same p agrees. A kept span
//     of a trace sampled with p < 1 carries the trace state `ot=th:<T>`:
//     a backend that derives metrics from spans scales each by 1/p.
//   - Always kept: a trace one of whose events is a server error (the
//     gRPC codes spans.go fails a span on, HTTP 5xx, a failed outbound
//     call) or took at least Slow, and that event arrives before or with
//     the root, is kept whole — the root decides with what was held before
//     it. Such a trace carries no trace state, even when its probability
//     would have kept it too: it is kept whatever p says, so a backend
//     must count it once, not 1/p times.
//   - Late: decisions are remembered (DecisionWindow traces); an event
//     arriving after its trace was decided follows the decision. A server
//     error or a slow call arriving after its trace was DROPPED is exported
//     alone — the trace's other spans are gone, it is not made whole — and
//     one arriving after its trace was kept is exported without the trace
//     state (it would have been exported either way).
//   - Forgotten: a decision leaves the window DecisionWindow traces later.
//     An event of the trace arriving after that is decided afresh, like a
//     trace without its root: held, then decided after Hold with the
//     lowest p of the moment (a root — a redelivered batch's — with its
//     instance's p of the moment). The rule is the same function of the
//     trace id, so the late decision agrees with the first whenever the
//     probability it uses is the same; with a lower one it can only drop
//     what was kept (a span of a kept trace is missing), with a higher one
//     only keep what was dropped (a span of a dropped trace is exported
//     alone).
//   - No root: a trace whose root does not arrive within Hold (its root is
//     in another subscriber replica's batches, or the request entered by no
//     edge — a job, the in-bundle CLI) is decided by the same rule with the
//     lowest p among the instances seen recently (1 when none). The hold
//     buffer is bounded by SpanBuffer: past it the oldest held trace (by
//     when it was first held) is decided so, in constant time.
//   - Fast path: with no fixed ratio below 1 and every instance seen
//     recently at p = 1, an event is kept at once — nothing waits.
//
// Replicas: whole-or-absent holds for one subscriber replica (the default,
// and a composed single binary) and whenever p is 1. With several replicas
// a trace whose events reach different replicas is decided consistently
// only while the instances' p agree, and a forced keep (an error, a slow
// call) keeps only the share of the replica that saw it.

// Sampling configures it. The zero Sampling keeps every trace.
type Sampling struct {
	// Threshold is the root-event rate, per gateway instance, in calls per
	// second, above which traces are sampled to keep about that rate.
	// 0: never sampled automatically.
	Threshold float64
	// Ratio, when RatioSet, is a fixed probability (0..1) instead of the
	// automatic one; 1 keeps every trace.
	Ratio    float64
	RatioSet bool
	// Slow: a call at least this long keeps its trace. 0 → DefaultSlow;
	// negative: none is kept for being slow.
	Slow time.Duration
	// Hold is how long a trace's events wait for its root. 0 →
	// DefaultHold.
	Hold time.Duration
	// Window is the span the automatic rate is measured over. 0 →
	// DefaultWindow.
	Window time.Duration
}

// Sampling defaults.
const (
	DefaultThreshold = 50
	DefaultSlow      = time.Second
	DefaultHold      = 5 * time.Second
	DefaultWindow    = 10 * time.Second
	// DecisionWindow is how many traces' decisions are remembered.
	DecisionWindow = 1 << 16
	// instanceStale: an instance not seen this long no longer counts for
	// the lowest p.
	instanceStale = time.Minute
)

func (s Sampling) withDefaults() Sampling {
	if s.Slow == 0 {
		s.Slow = DefaultSlow
	}
	if s.Hold <= 0 {
		s.Hold = DefaultHold
	}
	if s.Window <= 0 {
		s.Window = DefaultWindow
	}
	if s.RatioSet {
		s.Ratio = math.Min(math.Max(s.Ratio, 0), 1)
	}
	return s
}

type instKey struct{ service, instance string }

// instRate measures one instance's root events: two windows, the current
// and the previous, the previous weighted by how much of it the sliding
// window still covers.
type instRate struct {
	start     time.Time
	cur, prev float64
	last      time.Time
}

func (r *instRate) roll(now time.Time, w time.Duration) {
	switch el := now.Sub(r.start); {
	case el >= 2*w:
		r.prev, r.cur, r.start = 0, 0, now
	case el >= w:
		r.prev, r.cur, r.start = r.cur, 0, r.start.Add(w)
	}
}

func (r *instRate) add(now time.Time, w time.Duration, n float64) {
	r.roll(now, w)
	r.cur += n
	r.last = now
}

// perSecond is the rate over the sliding window ending at now.
func (r *instRate) perSecond(now time.Time, w time.Duration) float64 {
	r.roll(now, w)
	frac := min(float64(now.Sub(r.start))/float64(w), 1)
	return (r.prev*(1-frac) + r.cur) / w.Seconds()
}

type decision struct {
	keep bool
	// state is the kept spans' trace state ("" for none).
	state string
}

type heldTrace struct {
	first time.Time
	spans []*pendingSpan
	force bool
	// seq is its place in the sampler's order: a trace held again after
	// it was released has a new one.
	seq uint64
}

// heldRef is one entry of the hold order.
type heldRef struct {
	tid [16]byte
	seq uint64
}

// sampler decides. Not safe for concurrent use: the exporter calls it under
// its lock.
type sampler struct {
	cfg       Sampling
	maxHeld   int
	rates     map[instKey]*instRate
	decided   decisions
	held      map[[16]byte]*heldTrace
	heldSpans int
	// order is the held traces by first seen (the order they were first
	// held), oldest at head: what the hold buffer evicts and expires,
	// without scanning held. A trace released by its root stays in it
	// until it reaches the head, and is skipped there (its seq no longer
	// matches).
	order   []heldRef
	head    int
	nextSeq uint64
}

// hold is a new held trace of tid, at the end of the order.
func (s *sampler) hold(now time.Time, tid [16]byte) *heldTrace {
	s.skipReleased()
	s.nextSeq++
	ht := &heldTrace{first: now, seq: s.nextSeq}
	s.held[tid] = ht
	s.order = append(s.order, heldRef{tid: tid, seq: ht.seq})
	return ht
}

// oldest is the held trace first seen earliest; ok is false when none is
// held. Released traces at the head of the order are let go on the way.
func (s *sampler) oldest() (tid [16]byte, ht *heldTrace, ok bool) {
	s.skipReleased()
	if s.head == len(s.order) {
		return tid, nil, false
	}
	ref := s.order[s.head]
	return ref.tid, s.held[ref.tid], true
}

// release removes tid's held trace: from held at once, from the order when
// it reaches the head.
func (s *sampler) release(tid [16]byte, ht *heldTrace) {
	delete(s.held, tid)
	s.heldSpans -= len(ht.spans)
}

// skipReleased drops the released traces at the head of the order, and
// compacts the order once its dead head is most of it.
func (s *sampler) skipReleased() {
	for s.head < len(s.order) {
		ref := s.order[s.head]
		if ht := s.held[ref.tid]; ht != nil && ht.seq == ref.seq {
			break
		}
		s.order[s.head] = heldRef{}
		s.head++
	}
	if s.head == len(s.order) {
		s.order, s.head = s.order[:0], 0
	} else if s.head > 1024 && s.head > len(s.order)/2 {
		n := copy(s.order, s.order[s.head:])
		clear(s.order[n:])
		s.order, s.head = s.order[:n], 0
	}
}

func newSampler(cfg Sampling, maxHeld int) *sampler {
	return &sampler{cfg: cfg.withDefaults(), maxHeld: maxHeld, rates: map[instKey]*instRate{}, decided: newDecisions(DecisionWindow), held: map[[16]byte]*heldTrace{}}
}

// route is what becomes of one call event's span: the spans to export now
// (this one, and those of its trace it released), or none.
func (s *sampler) route(now time.Time, h exporter.Header, ev exporter.Event, p *pendingSpan) []*pendingSpan {
	raw := ev.Raw()
	root := isRoot(raw)
	var inst *instRate
	if root {
		k := instKey{h.Service, h.Instance}
		if inst = s.rates[k]; inst == nil {
			inst = &instRate{start: now}
			s.rates[k] = inst
		}
		inst.add(now, s.cfg.Window, float64(ev.Weight()))
	}
	tid := ev.TraceID()
	if tid == ([16]byte{}) {
		return []*pendingSpan{p} // nothing to decide by
	}
	special := s.forced(raw)
	if d, ok := s.decided.get(tid); ok {
		switch {
		case d.keep:
			if !special {
				// A late error or slow call would have been exported had
				// the trace been dropped: it stands for itself alone, not
				// for 1/p calls.
				p.span.TraceState = d.state
			}
			return []*pendingSpan{p}
		case special:
			return []*pendingSpan{p} // an error or a slow call is kept alone
		}
		spansSampledOutC.Add(1)
		return nil
	}
	if root {
		prob := s.cfg.Ratio
		if !s.cfg.RatioSet {
			prob = s.automatic(inst.perSecond(now, s.cfg.Window))
		}
		force := special
		var spans []*pendingSpan
		if ht := s.held[tid]; ht != nil {
			s.release(tid, ht)
			spans = ht.spans
			force = force || ht.force
		}
		spans = append(spans, p)
		return s.decide(tid, prob, force, spans)
	}
	if s.keepAllNow(now) {
		s.decided.put(tid, decision{keep: true})
		return []*pendingSpan{p}
	}
	ht := s.held[tid]
	if ht == nil {
		ht = s.hold(now, tid)
	}
	ht.spans = append(ht.spans, p)
	ht.force = ht.force || special
	s.heldSpans++
	if s.heldSpans > s.maxHeld {
		return s.evictOldest(now)
	}
	return nil
}

// decide decides a trace with probability prob (force: kept whatever it
// says) and answers its spans when kept.
func (s *sampler) decide(tid [16]byte, prob float64, force bool, spans []*pendingSpan) []*pendingSpan {
	byRatio := consistentKeep(tid, prob)
	d := decision{keep: byRatio || force}
	if byRatio && prob < 1 && !force {
		// Only a trace its probability alone kept stands for 1/p traces:
		// a forced one is kept whatever p says, so it stands for itself —
		// with the threshold too, a backend would count it 1/p times.
		d.state = "ot=th:" + thresholdHex(prob)
	}
	s.decided.put(tid, d)
	if !d.keep {
		spansSampledOutC.Add(int64(len(spans)))
		return nil
	}
	for _, p := range spans {
		p.span.TraceState = d.state
	}
	return spans
}

// automatic is the probability that keeps about Threshold of rate.
func (s *sampler) automatic(rate float64) float64 {
	if s.cfg.Threshold <= 0 || rate <= s.cfg.Threshold {
		return 1
	}
	return s.cfg.Threshold / rate
}

// lowest is the probability a trace without its root is decided with: the
// fixed ratio, else the lowest of the instances seen recently (1 if none).
func (s *sampler) lowest(now time.Time) float64 {
	if s.cfg.RatioSet {
		return s.cfg.Ratio
	}
	p := 1.0
	for k, r := range s.rates {
		if now.Sub(r.last) > instanceStale {
			delete(s.rates, k)
			continue
		}
		p = math.Min(p, s.automatic(r.perSecond(now, s.cfg.Window)))
	}
	return p
}

// keepAllNow: every trace is kept whatever its root says — no ratio below
// 1, and every instance seen recently at p = 1.
func (s *sampler) keepAllNow(now time.Time) bool {
	if s.cfg.RatioSet {
		return s.cfg.Ratio >= 1
	}
	return s.lowest(now) >= 1
}

// expire decides the traces held longer than Hold: from the head of the
// order, the oldest first, until one is younger.
func (s *sampler) expire(now time.Time) []*pendingSpan {
	var out []*pendingSpan
	var p float64
	first := true
	for {
		tid, ht, ok := s.oldest()
		if !ok || now.Sub(ht.first) < s.cfg.Hold {
			return out
		}
		if first {
			p, first = s.lowest(now), false
		}
		s.release(tid, ht)
		out = append(out, s.decide(tid, p, ht.force, ht.spans)...)
	}
}

// drain decides every held trace (the bundle drains).
func (s *sampler) drain() []*pendingSpan {
	var out []*pendingSpan
	if len(s.held) == 0 {
		return nil
	}
	p := s.lowest(time.Now())
	for tid, ht := range s.held {
		out = append(out, s.decide(tid, p, ht.force, ht.spans)...)
	}
	s.held, s.heldSpans = map[[16]byte]*heldTrace{}, 0
	s.order, s.head = nil, 0
	return out
}

// evictOldest decides the trace held longest (the hold buffer is full): the
// head of the order, O(1) amortized.
func (s *sampler) evictOldest(now time.Time) []*pendingSpan {
	tid, ht, ok := s.oldest()
	if !ok {
		return nil
	}
	s.release(tid, ht)
	return s.decide(tid, s.lowest(now), ht.force, ht.spans)
}

// forced: a server error, or a call at least Slow long.
func (s *sampler) forced(raw *syseventspb.SystemEvent) bool {
	if s.cfg.Slow > 0 && raw.GetDurationNanos() >= int64(s.cfg.Slow) {
		return true
	}
	if raw.GetEdge().GetHttpStatus() >= 500 || raw.GetOutbound().GetHttpStatus() >= 500 {
		return true
	}
	if raw.GetKind() == syseventspb.Kind_KIND_CLIENT {
		return codes.Code(raw.GetCode()) != codes.OK
	}
	return serverError(codes.Code(raw.GetCode()))
}

// isRoot: the gateway call a request entered by.
func isRoot(raw *syseventspb.SystemEvent) bool {
	if len(raw.GetChain()) > 0 || raw.GetKind() == syseventspb.Kind_KIND_CLIENT {
		return false
	}
	if raw.GetEdge() != nil {
		return true
	}
	switch raw.GetOrigin() {
	case "rest", "rpc", "cli", "mcp", "admin":
		return true
	}
	return false
}

// threshold is T = round((1-p)·2^56), the rejection threshold of
// OpenTelemetry's consistent probability sampling.
func threshold(p float64) uint64 {
	t := math.Round((1 - p) * (1 << 56))
	if t >= 1<<56 {
		return 1<<56 - 1
	}
	return uint64(max(t, 0))
}

// thresholdHex is T as the `th` of the `ot` trace state: 14 hex digits,
// trailing zeros trimmed; "0" keeps every trace.
func thresholdHex(p float64) string {
	h := strings.TrimRight(fmt.Sprintf("%014x", threshold(p)), "0")
	if h == "" {
		return "0"
	}
	return h
}

// consistentKeep: the trace id's lower 56 bits against T.
func consistentKeep(tid [16]byte, p float64) bool {
	if p >= 1 {
		return true
	}
	if p <= 0 {
		return false
	}
	var r uint64
	for _, b := range tid[9:] {
		r = r<<8 | uint64(b)
	}
	return r >= threshold(p)
}

// decisions remembers the last n traces' decisions.
type decisions struct {
	m    map[[16]byte]decision
	ring [][16]byte
	next int
}

func newDecisions(n int) decisions {
	return decisions{m: make(map[[16]byte]decision), ring: make([][16]byte, 0, n)}
}

func (d *decisions) get(tid [16]byte) (decision, bool) {
	v, ok := d.m[tid]
	return v, ok
}

func (d *decisions) put(tid [16]byte, v decision) {
	if _, ok := d.m[tid]; !ok {
		if len(d.ring) < cap(d.ring) {
			d.ring = append(d.ring, tid)
		} else {
			delete(d.m, d.ring[d.next])
			d.ring[d.next] = tid
			d.next = (d.next + 1) % len(d.ring)
		}
	}
	d.m[tid] = v
}

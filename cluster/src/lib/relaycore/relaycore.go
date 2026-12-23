// Package relaycore is a relay's scheduling core: capacity, a queue, and
// tickets. It holds no storage and survives nothing — a restart drops every
// queue place and every outstanding ticket, which is correct, because the
// slots those tickets named are gone too.
//
// Split out from the gRPC server so the rules below can be tested as rules. A
// queue whose only test is "the RPC worked" is a queue whose race conditions
// are discovered in production.
//
// # One queue, two ways to stand in it
//
// A RESERVATION is a place in the queue with an id. Its holder learns how it
// stands by asking (Poll), and its presence is that asking: a reservation not
// polled within PollTimeout is abandoned, so a client that crashed holds
// nothing. That is the shape a control plane needs when it must answer in
// short unary calls — it reserves, returns at once, and polls on its client's
// behalf.
//
// Wait is the other shape — block until granted, presence held by a live
// connection — and it is a reservation too: the same queue, the same grant,
// with the open call standing in for the polls.
package relaycore

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Grant is one slot, held for whoever was at the head of the queue.
type Grant struct {
	Ticket    string
	ExpiresAt time.Time
}

// State is where a reservation stands: granted, or queued at Position.
type State struct {
	// Position is the 1-based place in the queue; 0 once granted.
	Position int
	// Grant is set once a slot is this reservation's.
	Grant *Grant
}

// Reservation is a place taken by Reserve, and how it stood when taken.
type Reservation struct {
	ID string
	State
}

var (
	// ErrNoSuchTicket covers redeemed, expired and invented tickets with ONE
	// error on purpose. Telling a caller which of the three it was tells an
	// attacker whether a guessed ticket ever existed.
	ErrNoSuchTicket = errors.New("relaycore: no such ticket")
	// ErrNoSuchReservation is the same rule for reservations: abandoned,
	// cancelled, redeemed, expired and invented all read alike. The answer to
	// every one of them is to place again.
	ErrNoSuchReservation = errors.New("relaycore: no such reservation")
	// ErrDraining is a relay taking no new work. It is not a failure of the
	// caller's request: another relay may take it now.
	ErrDraining = errors.New("relaycore: relay is draining")
	// ErrQueueFull refuses a new waiter while the queue holds MaxQueue.
	ErrQueueFull = errors.New("relaycore: the queue of waiting callers is full")
	// ErrOwnerQueueFull refuses a new waiter whose owner already holds
	// MaxQueuePerOwner places in the queue. Other owners still queue.
	ErrOwnerQueueFull = errors.New("relaycore: this caller already holds its share of the queue")
	// ErrEngineMismatch refuses to redeem a ticket for another engine than
	// the one its reservation was taken for. The ticket is NOT spent: the
	// caller named the wrong engine, and the place is still the reservation's.
	ErrEngineMismatch = errors.New("relaycore: the call names another engine than its reservation")
)

// reservation is one place in the queue, and later the slot it was granted.
type reservation struct {
	id string

	// engine is what the work needs the worker to run (ReserveEngine), or
	// empty for work that binds none. Carried to the ticket so the proxy can
	// hold the call to it.
	engine string

	// run is what the reserver chose for the run (ReserveRun), carried to the
	// ticket beside the engine so the proxy can hand it to the worker. Never
	// interpreted here.
	run map[string]string

	// owner is whom Reserve took the place for. A poll or cancel naming any
	// other owner is answered as if the id were unknown (see Poll). Empty for a
	// Wait, whose id is never handed out.
	owner string

	// changed is poked (never blocking) whenever this reservation's state
	// moves: a new position, a grant, an eviction. Only Wait listens.
	changed chan struct{}
	// lastPos is the position last announced, so a notification fires on a
	// CHANGE rather than on every queue mutation.
	lastPos int

	grant *Grant
	// seen is whether the grant has been RETURNED to anyone yet. Until it
	// has, its ticket has no expiry running — see Poll.
	seen bool

	// abandon fires when a polled reservation was not polled within the
	// pool's PollTimeout. Nil for a Wait, whose open call is its presence.
	abandon *time.Timer

	// evicted marks a reservation drained out of the queue. It stays in the
	// map as a tombstone until its next poll answers ErrDraining once — "place
	// again" rather than an unexplained "no such reservation".
	evicted bool
}

// Pool is one relay's capacity and the queue in front of it.
type Pool struct {
	// ceiling is the relay's own upper bound, or 0 for none. The EFFECTIVE
	// capacity is what the attached workers add up to, capped by this.
	ceiling     int
	ttl         time.Duration
	pollTimeout time.Duration
	now         func() time.Time
	newID       func() string

	mu sync.Mutex
	// capacity is DERIVED: SetCapacity is called by whatever tracks the
	// attached workers, and it starts at zero because a relay with nobody
	// attached can run nothing.
	//
	// It used to be a static RELAY_CAPACITY, which meant a relay with zero
	// workers happily granted its full complement of slots. Every one of those
	// callers was told TaskGranted — success, by the contract — and only found
	// out at the proxy, with "the ticket was valid but no admitted worker is
	// attached right now". A grant is supposed to BE a slot; for a pool whose
	// machines come and go, that was not an edge case but the normal morning.
	capacity int
	// inUse counts every slot spoken for: granted (redeemed or not).
	inUse int
	// tickets are granted and not yet redeemed. The timer is the claim
	// window; NIL while the grant has not been returned to anyone.
	tickets map[string]*time.Timer
	// byTicket finds the reservation a ticket belongs to, so redeeming or
	// expiring it also retires the reservation.
	byTicket map[string]*reservation
	// ticketEngine is the engine an outstanding ticket was granted for, kept
	// beside the ticket rather than read off its reservation: a reservation is
	// forgotten when its grant is first returned, the ticket outlives it.
	ticketEngine map[string]string
	// ticketRun is the run settings an outstanding ticket carries, kept
	// beside the ticket for the same reason as ticketEngine.
	ticketRun map[string]map[string]string

	// Per-engine capacity (SetEngineCapacity). Nil engineCap means none was
	// ever reported, and engines are not counted: the pool is one queue, as
	// before workers announced engines. Otherwise a reservation for engine E
	// is granted only while the slots held for E stay under what the workers
	// running E can take — anyCap (workers naming no engine, which run
	// anything) plus engineCap[E]. A reservation for an engine that is full
	// waits while later ones for other engines go ahead of it: one queue per
	// engine, in arrival order within each.
	engineCap    map[string]int
	anyCap       int
	engineInUse  map[string]int
	reservations map[string]*reservation
	queue        []*reservation
	maxQueue     int
	// queuedBy counts the places each owner holds in the queue (not its
	// grants), for maxPerOwner. The empty owner is not counted: it is a
	// control plane from before owners existed, and every caller it serves
	// shares it.
	queuedBy    map[string]int
	maxPerOwner int
	// draining is one-way for the life of the process. A relay is drained to
	// be taken away; bringing it back is a restart, which is also what clears
	// every other piece of state it holds.
	draining bool
}

// Options configures a Pool.
//
// A zero TTL is still refused — a ticket that expires before it can be used is
// almost certainly a config that did not load. Capacity is different now: it
// is a CEILING, it is optional, and zero means "whatever the workers add up
// to". A relay that wants to cap itself below its fleet (bandwidth, a shared
// box) sets it; most do not.
type Options struct {
	// Capacity is the relay's own upper bound, or 0 for none. It is not the
	// capacity — SetCapacity supplies that from the attached workers.
	Capacity  int
	TicketTTL time.Duration
	// PollTimeout is how long a polled reservation survives without a poll
	// before it is abandoned. Zero uses DefaultPollTimeout. Size it at a few
	// poll intervals: one late poll must not cost a client its place.
	PollTimeout time.Duration
	// MaxQueue bounds the callers waiting for a slot; 0 means
	// DefaultMaxQueue. Each waiter holds memory and a timer, and the queue
	// is scanned for positions, so it cannot be allowed to grow without end.
	MaxQueue int
	// MaxQueuePerOwner bounds the places ONE owner (a caller, as the control
	// plane names it — see Reserve) may hold in the queue; 0 means half of
	// MaxQueue. Without it a single caller could take the whole queue and
	// every other caller would be refused QUEUE_FULL behind it.
	MaxQueuePerOwner int
	// Now and NewID are seams for tests. Nil uses the real ones.
	Now   func() time.Time
	NewID func() string
}

// DefaultPollInterval is how often a polling client is asked to come back,
// and DefaultPollTimeout how long a reservation lives without it: about three
// missed polls.
const (
	DefaultPollInterval = 3 * time.Second
	DefaultPollTimeout  = 10 * time.Second
	DefaultMaxQueue     = 1000
)

// DefaultMaxQueuePerOwner is the per-owner bound when none is configured:
// half the queue, at least one. Half, so no one caller can fill the queue,
// while a project whose own code is one caller (see the control plane's
// holders) still queues deep.
func DefaultMaxQueuePerOwner(maxQueue int) int {
	if maxQueue < 2 {
		return 1
	}
	return maxQueue / 2
}

func New(o Options) (*Pool, error) {
	if o.Capacity < 0 {
		return nil, fmt.Errorf("relaycore: capacity ceiling cannot be negative, got %d", o.Capacity)
	}
	if o.TicketTTL <= 0 {
		return nil, fmt.Errorf("relaycore: ticket TTL must be positive, got %s", o.TicketTTL)
	}
	if o.MaxQueue < 0 {
		return nil, fmt.Errorf("relaycore: queue limit cannot be negative, got %d", o.MaxQueue)
	}
	if o.MaxQueue == 0 {
		o.MaxQueue = DefaultMaxQueue
	}
	if o.MaxQueuePerOwner < 0 {
		return nil, fmt.Errorf("relaycore: per-caller queue limit cannot be negative, got %d", o.MaxQueuePerOwner)
	}
	if o.MaxQueuePerOwner == 0 {
		o.MaxQueuePerOwner = DefaultMaxQueuePerOwner(o.MaxQueue)
	}
	if o.MaxQueuePerOwner > o.MaxQueue {
		return nil, fmt.Errorf("relaycore: per-caller queue limit %d is above the queue limit %d", o.MaxQueuePerOwner, o.MaxQueue)
	}
	if o.PollTimeout < 0 {
		return nil, fmt.Errorf("relaycore: poll timeout cannot be negative, got %s", o.PollTimeout)
	}
	p := &Pool{
		ceiling:      o.Capacity,
		ttl:          o.TicketTTL,
		pollTimeout:  o.PollTimeout,
		maxQueue:     o.MaxQueue,
		maxPerOwner:  o.MaxQueuePerOwner,
		queuedBy:     map[string]int{},
		now:          o.Now,
		newID:        o.NewID,
		tickets:      map[string]*time.Timer{},
		byTicket:     map[string]*reservation{},
		ticketEngine: map[string]string{},
		ticketRun:    map[string]map[string]string{},
		engineInUse:  map[string]int{},
		reservations: map[string]*reservation{},
	}
	if p.pollTimeout == 0 {
		p.pollTimeout = DefaultPollTimeout
	}
	if p.now == nil {
		p.now = time.Now
	}
	if p.newID == nil {
		p.newID = randomID
	}
	return p, nil
}

func randomID() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A ticket that is not unpredictable is not a credential. There is no
		// degraded mode worth having here.
		panic("relaycore: no entropy for a ticket: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Reserve takes a place in the queue and returns AT ONCE — granted when there
// is room, queued with a position otherwise. The holder learns what happens
// next by polling, and keeps the place only by polling.
//
// A reservation ID is 32 random bytes, and it is bound to owner: only a Poll
// or Cancel naming the same owner reaches it. The id alone is not enough to
// collect the grant, so one that leaked is not a credential on its own.
func (p *Pool) Reserve(owner string) (Reservation, error) {
	return p.ReserveEngine(owner, "")
}

// ReserveEngine is Reserve for work that needs the worker to run engine. The
// grant's ticket then redeems only for a call naming the same engine, or none
// (ClaimEngine). The pool itself does not queue per engine: which workers
// carry it is the caller's to check before reserving.
func (p *Pool) ReserveEngine(owner, engine string) (Reservation, error) {
	return p.ReserveRun(owner, engine, nil)
}

// ReserveRun is ReserveEngine for work whose reserver chose settings for the
// run: ClaimRun hands them back with the engine, for the proxy to forward to
// the worker. They are copied, and the pool never reads them.
//
// They are set on the reservation BEFORE it can be granted: enqueueLocked
// promotes at once when a slot is free, and a grant made before the settings
// were attached would carry none.
func (p *Pool) ReserveRun(owner, engine string, run map[string]string) (Reservation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.draining {
		return Reservation{}, ErrDraining
	}
	r, err := p.enqueueLocked(owner, engine, copyRun(run))
	if err != nil {
		return Reservation{}, err
	}
	r.abandon = time.AfterFunc(p.pollTimeout, func() { p.abandonReservation(r) })
	st, err := p.pollLocked(r)
	return Reservation{ID: r.id, State: st}, err
}

// Poll reports how a reservation stands, and is what keeps it alive.
//
// # The claim window starts HERE
//
// A slot granted to a reservation is held without a ticket expiry until a
// poll first returns the grant. Before that nobody can redeem it — the ticket
// exists in this process and nowhere else — so a TTL started at the grant
// would burn while the client sleeps until its next poll, and any TTL shorter
// than the poll interval would hand out tickets dead on arrival. The slot is
// not held forever meanwhile: the abandonment timer still runs, so a client
// that vanished gives it back.
//
// A repeated poll after that returns the SAME grant, so a client whose first
// answer was lost in transit does not lose its slot to it.
//
// A poll naming another owner than the one Reserve recorded is
// ErrNoSuchReservation, exactly like an id never issued, and changes nothing:
// it neither keeps the reservation alive nor starts the claim window.
func (p *Pool) Poll(id, owner string) (State, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.ownedLocked(id, owner)
	if !ok {
		return State{}, ErrNoSuchReservation
	}
	return p.pollLocked(r)
}

// ownedLocked finds a reservation by id, only for its owner.
func (p *Pool) ownedLocked(id, owner string) (*reservation, bool) {
	r, ok := p.reservations[id]
	if !ok || subtle.ConstantTimeCompare([]byte(r.owner), []byte(owner)) != 1 {
		return nil, false
	}
	return r, true
}

func (p *Pool) pollLocked(r *reservation) (State, error) {
	if r.evicted {
		// One-shot: the place-again answer is given once, then the
		// reservation is forgotten like any other.
		p.forgetLocked(r)
		return State{}, ErrDraining
	}
	if r.grant != nil {
		if !r.seen {
			r.seen = true
			if r.abandon != nil {
				// From here the ticket's own window governs the slot.
				r.abandon.Stop()
			}
			r.grant.ExpiresAt = p.now().Add(p.ttl)
			ticket := r.grant.Ticket
			p.tickets[ticket] = time.AfterFunc(p.ttl, func() { p.expire(ticket) })
		}
		g := *r.grant
		return State{Grant: &g}, nil
	}
	if r.abandon != nil {
		r.abandon.Reset(p.pollTimeout)
	}
	return State{Position: p.positionLocked(r)}, nil
}

// Cancel gives a reservation up: its queue place, or the slot it was granted
// if the ticket has not been redeemed. Idempotent, and silent about ids it
// does not know — the outcome the caller wants is already true. An id owned
// by someone else is one it does not know: nothing is cancelled.
func (p *Pool) Cancel(id, owner string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r, ok := p.ownedLocked(id, owner); ok {
		p.retireLocked(r)
	}
}

// Wait joins the queue and blocks until a slot is granted to THIS caller, or
// ctx ends.
//
// onPosition is called with a 1-based queue position whenever it changes, and
// never when the grant is immediate — a caller that is served at once should
// see one event, not a position followed by a grant.
//
// It is a reservation whose presence is the open call instead of polls: no
// abandonment timer, and leaving (ctx ending) cancels it.
//
// # Why the grant is targeted rather than announced
//
// The pool does not publish "a slot is free" and let waiters race for it. It
// picks the head of the queue and hands the slot to that waiter alone. There
// is therefore no race to lose: a second waiter never sees the slot, so it
// cannot take one that was already given away, and no compare-and-swap is
// needed to make that true.
func (p *Pool) Wait(ctx context.Context, onPosition func(int) error) (Grant, error) {
	return p.WaitFor(ctx, "", onPosition)
}

// WaitFor is Wait for a named owner, which counts against MaxQueuePerOwner
// like a reservation of the same owner. The owner is never handed out: a Wait
// is not polled, so nobody else can name its place.
func (p *Pool) WaitFor(ctx context.Context, owner string, onPosition func(int) error) (Grant, error) {
	p.mu.Lock()
	if p.draining {
		p.mu.Unlock()
		return Grant{}, ErrDraining
	}
	r, err := p.enqueueLocked(owner, "", nil)
	p.mu.Unlock()
	if err != nil {
		return Grant{}, err
	}

	if onPosition == nil {
		onPosition = func(int) error { return nil }
	}
	reported := 0
	for {
		st, err := p.Poll(r.id, r.owner)
		switch {
		case err != nil:
			return Grant{}, err
		case st.Grant != nil:
			return *st.Grant, nil
		case st.Position != reported:
			// Every CHANGE, not just the first. A caller watching a queue
			// sees it shorten as the places ahead are granted or give up;
			// reporting only the initial number would have it stare at a
			// position that stopped being true seconds later.
			reported = st.Position
			if err := onPosition(st.Position); err != nil {
				p.Cancel(r.id, r.owner)
				return Grant{}, err
			}
		}
		select {
		case <-r.changed:
		case <-ctx.Done():
			// The caller left. Its place goes away with it — which is the
			// whole reason the queue is held by a live connection and not by a
			// row with a timeout somebody has to sweep. A grant that crossed
			// the cancellation goes back too.
			p.Cancel(r.id, r.owner)
			return Grant{}, ctx.Err()
		}
	}
}

// copyRun is run's own copy, nil for none.
func copyRun(run map[string]string) map[string]string {
	if len(run) == 0 {
		return nil
	}
	out := make(map[string]string, len(run))
	for k, v := range run {
		out[k] = v
	}
	return out
}

func (p *Pool) enqueueLocked(owner, engine string, run map[string]string) (*reservation, error) {
	if len(p.queue) >= p.maxQueue {
		return nil, ErrQueueFull
	}
	// Checked against places QUEUED, not reservations held: a grant has left
	// the queue and keeps nobody waiting. An owner at its share is refused
	// even when this one would be granted at once — whether it would is a
	// race with the other places it holds, and a refusal that depends on it
	// would be one a caller cannot reason about.
	if owner != "" && p.queuedBy[owner] >= p.maxPerOwner {
		return nil, ErrOwnerQueueFull
	}
	r := &reservation{id: p.newID(), owner: owner, engine: engine, run: run, changed: make(chan struct{}, 1)}
	p.reservations[r.id] = r
	p.queue = append(p.queue, r)
	p.countQueuedLocked(r, 1)
	p.promoteLocked()
	return r, nil
}

// countQueuedLocked moves r's owner's count of queued places by delta.
func (p *Pool) countQueuedLocked(r *reservation, delta int) {
	if r.owner == "" {
		return
	}
	if n := p.queuedBy[r.owner] + delta; n > 0 {
		p.queuedBy[r.owner] = n
	} else {
		delete(p.queuedBy, r.owner)
	}
}

// positionLocked is r's place in ITS queue: the places ahead of it that it
// waits behind. With engines counted, a place for one engine does not wait
// behind places for another, so those are not counted.
func (p *Pool) positionLocked(r *reservation) int {
	ahead := 0
	for _, q := range p.queue {
		if q == r {
			return ahead + 1
		}
		if p.engineCap == nil || r.engine == "" || q.engine == "" || q.engine == r.engine {
			ahead++
		}
	}
	return 0
}

func poke(r *reservation) {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// notifyLocked tells every queued reservation that its place moved.
//
// Called after ANY queue mutation — an enqueue, a promotion, a departure —
// because all three move somebody. Pokes never block: a listener that has not
// consumed the last one reads the newest state when it does.
func (p *Pool) notifyLocked() {
	for _, q := range p.queue {
		if pos := p.positionLocked(q); q.lastPos != pos {
			q.lastPos = pos
			poke(q)
		}
	}
}

// engineRoomLocked: may one more slot be held for engine? Work that binds no
// engine runs anywhere; so does every engine while no per-engine capacity was
// ever reported.
func (p *Pool) engineRoomLocked(engine string) bool {
	if engine == "" || p.engineCap == nil {
		return true
	}
	return p.engineInUse[engine] < p.anyCap+p.engineCap[engine]
}

// nextGrantableLocked is the first queued reservation whose engine has room:
// the head of the queue, unless its engine is full — then the next one for
// an engine that is not. -1 when none is.
func (p *Pool) nextGrantableLocked() int {
	for i, r := range p.queue {
		if p.engineRoomLocked(r.engine) {
			return i
		}
	}
	return -1
}

func (p *Pool) holdEngineLocked(engine string, delta int) {
	if engine == "" {
		return
	}
	if n := p.engineInUse[engine] + delta; n > 0 {
		p.engineInUse[engine] = n
	} else {
		delete(p.engineInUse, engine)
	}
}

// promoteLocked hands slots to the queue, in arrival order per engine, while
// capacity allows.
func (p *Pool) promoteLocked() {
	for p.inUse < p.capacity && len(p.queue) > 0 {
		i := p.nextGrantableLocked()
		if i < 0 {
			break
		}
		r := p.queue[i]
		p.queue = append(p.queue[:i], p.queue[i+1:]...)
		p.countQueuedLocked(r, -1)
		p.inUse++
		p.holdEngineLocked(r.engine, 1)
		ticket := p.newID()
		r.grant = &Grant{Ticket: ticket}
		// Reserved, with NO claim window yet: the window starts when the
		// grant is first returned (pollLocked). Until then the slot is held
		// by the reservation — and released by its abandonment if nobody
		// comes for it.
		p.tickets[ticket] = nil
		p.byTicket[ticket] = r
		if r.engine != "" {
			p.ticketEngine[ticket] = r.engine
		}
		if r.run != nil {
			p.ticketRun[ticket] = r.run
		}
		poke(r)
	}
	p.notifyLocked()
}

// abandonReservation is a polled reservation's timer: nobody asked about it
// in time, so it goes — queue place, unseen grant, or tombstone alike.
func (p *Pool) abandonReservation(r *reservation) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur, ok := p.reservations[r.id]; !ok || cur != r || r.seen {
		// Already gone, or its grant was returned and the ticket's own window
		// governs now.
		return
	}
	p.retireLocked(r)
}

// retireLocked removes a reservation in whatever state it is in, giving back
// what it held.
func (p *Pool) retireLocked(r *reservation) {
	for i, q := range p.queue {
		if q == r {
			p.queue = append(p.queue[:i], p.queue[i+1:]...)
			p.countQueuedLocked(r, -1)
			p.notifyLocked()
			break
		}
	}
	if r.grant != nil {
		// Still unredeemed, or nothing: releaseLocked ignores a ticket that
		// is no longer outstanding.
		p.releaseLocked(r.grant.Ticket)
	}
	p.forgetLocked(r)
}

func (p *Pool) forgetLocked(r *reservation) {
	if r.abandon != nil {
		r.abandon.Stop()
	}
	if r.grant != nil {
		delete(p.byTicket, r.grant.Ticket)
	}
	delete(p.reservations, r.id)
}

// SetCapacity reports how much the attached workers can take right now.
//
// Called on every change to the fleet — a worker attaches, leaves, drains or
// reports itself unhealthy — and it promotes immediately, so a queued caller
// is granted the moment a machine shows up rather than on the next arrival.
//
// Shrinking below what is in use is normal and safe: the loop below only ever
// promotes while there is room, so a shrunk pool simply stops granting until
// the work in flight drains. Nothing is revoked — a ticket already handed out
// is a promise, and taking it back would break the contract to fix an estimate.
func (p *Pool) SetCapacity(n int) {
	if n < 0 {
		n = 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ceiling > 0 && n > p.ceiling {
		n = p.ceiling
	}
	if n == p.capacity {
		return
	}
	p.capacity = n
	p.promoteLocked()
}

// SetEngineCapacity reports, per engine, what the attached ready workers that
// run it can take: any is the slots of workers that name no engine (they run
// every one), byEngine the slots of workers that name each engine. Called on
// every change to the fleet, beside SetCapacity, and it promotes at once.
// Like SetCapacity, shrinking below what is held revokes nothing.
func (p *Pool) SetEngineCapacity(any int, byEngine map[string]int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.anyCap = max(any, 0)
	p.engineCap = make(map[string]int, len(byEngine))
	for e, n := range byEngine {
		if e != "" && n > 0 {
			p.engineCap[e] = n
		}
	}
	p.promoteLocked()
}

func (p *Pool) expire(ticket string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r, ok := p.byTicket[ticket]; ok {
		p.forgetLocked(r)
	}
	p.releaseLocked(ticket)
}

// Claim redeems a ticket, converting a time-bounded reservation into a slot
// held by the caller's work. Single use: the ticket is forgotten here, so a
// replay finds nothing — and the reservation it came from is finished.
func (p *Pool) Claim(ticket string) error {
	_, err := p.ClaimEngine(ticket, "")
	return err
}

// ClaimEngine is Claim for a call that names the engine it expects (empty:
// it names none). It returns the engine the ticket was granted for, empty for
// a reservation that bound none.
//
// A call naming ANOTHER engine than the ticket's is refused with
// ErrEngineMismatch and the ticket stays unspent. A call naming none is let
// through: a client from before engines sends no name, and the worker it
// reaches runs the reservation's engine anyway.
func (p *Pool) ClaimEngine(ticket, engine string) (string, error) {
	bound, _, err := p.ClaimRun(ticket, engine)
	return bound, err
}

// ClaimRun is ClaimEngine that also returns the run settings the ticket's
// reservation was taken with (ReserveRun), nil for none. The caller owns
// the map.
func (p *Pool) ClaimRun(ticket, engine string) (string, map[string]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.tickets[ticket]
	if !ok {
		return "", nil, ErrNoSuchTicket
	}
	if t == nil {
		// Never returned to anyone, so nobody can be holding it legitimately.
		// Unreachable for a ticket of 32 random bytes; refused rather than
		// assumed.
		return "", nil, ErrNoSuchTicket
	}
	bound := p.ticketEngine[ticket]
	if engine != "" && bound != "" && engine != bound {
		return "", nil, ErrEngineMismatch
	}
	run := p.ticketRun[ticket]
	t.Stop()
	delete(p.tickets, ticket)
	delete(p.ticketEngine, ticket)
	delete(p.ticketRun, ticket)
	if r, ok := p.byTicket[ticket]; ok {
		p.forgetLocked(r)
	}
	// inUse is NOT decremented: the slot moves from "reserved" to "running".
	// It comes back through Done.
	return bound, run, nil
}

// Done returns a slot held by running work that bound no engine.
func (p *Pool) Done() { p.DoneEngine("") }

// DoneEngine returns a slot held by running work for engine — the engine
// ClaimEngine returned for its ticket.
func (p *Pool) DoneEngine(engine string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inUse > 0 {
		p.inUse--
	}
	p.holdEngineLocked(engine, -1)
	p.promoteLocked()
}

// releaseLocked returns a slot still held by an unredeemed ticket.
func (p *Pool) releaseLocked(ticket string) {
	t, ok := p.tickets[ticket]
	if !ok {
		return
	}
	if t != nil {
		t.Stop()
	}
	p.holdEngineLocked(p.ticketEngine[ticket], -1)
	delete(p.tickets, ticket)
	delete(p.ticketEngine, ticket)
	delete(p.ticketRun, ticket)
	if p.inUse > 0 {
		p.inUse--
	}
	p.promoteLocked()
}

// Drain stops the relay taking new work: every place still queued is given
// up at once — a Wait returns ErrDraining, a polled reservation answers it on
// its next poll — and every later Wait or Reserve is refused with it.
//
// What it does NOT touch is the point of draining rather than stopping. A
// grant already made stays good — its holder was promised a slot and may be on
// its way — and work already running keeps its slot until it ends. An operator
// (or a SIGTERM) drains, waits for Stats().Held() to reach zero, and only then
// takes the relay away, so servers come and go without an outage.
//
// Idempotent, and one-way: see the `draining` field.
func (p *Pool) Drain() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.draining {
		return
	}
	p.draining = true
	for _, r := range p.queue {
		r.evicted = true
		poke(r)
	}
	p.queue = nil
	clear(p.queuedBy)
}

// Stats is what a relay is doing, for the control plane choosing a relay and
// for an operator waiting on a drain. Point-in-time and immediately stale,
// like every such number.
type Stats struct {
	// InUse is slots held by RUNNING work — a ticket was redeemed and its
	// connection has not ended.
	InUse int
	// Reserved is slots granted and not yet redeemed. They are spoken for: a
	// control plane must count them as load, and a drain must wait for them
	// (or their expiry).
	Reserved int
	// Queued is places waiting for a slot, held open or polled.
	Queued int
	// Capacity is what the attached, ready workers add up to (capped by the
	// relay's ceiling).
	Capacity int
	// Draining — the relay takes no new work.
	Draining bool
}

// Held is every slot spoken for, running or promised.
func (s Stats) Held() int { return s.InUse + s.Reserved }

// Stats reports the pool's current state.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	// inUse counts a slot from the GRANT, because that is when it stops being
	// available; the tickets map is the part of it nobody has redeemed yet.
	reserved := len(p.tickets)
	return Stats{
		InUse:    p.inUse - reserved,
		Reserved: reserved,
		Queued:   len(p.queue),
		Capacity: p.capacity,
		Draining: p.draining,
	}
}

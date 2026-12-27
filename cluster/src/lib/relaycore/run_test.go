package relaycore

import (
	"errors"
	"maps"
	"testing"
	"time"
)

var cacheRun = map[string]string{"cache-versions": "3", "cache-ttl": "48h"}

// A reservation granted at once carries its run settings to the ticket, and
// redeeming the ticket hands them back with the engine.
func TestClaimRun_AGrantAtOnceCarriesTheRun(t *testing.T) {
	p := newPolledPool(t, 1, time.Minute, time.Minute)
	run := maps.Clone(cacheRun)
	r, err := p.ReserveRun(me, "v0.3.0-rc.8", run)
	if err != nil {
		t.Fatal(err)
	}
	if r.Grant == nil {
		t.Fatal("a free pool did not grant at once")
	}
	// The pool keeps its own copy: the reserver's map is not the ticket's.
	run["cache-versions"] = "99"
	engine, got, err := p.ClaimRun(r.Grant.Ticket, "v0.3.0-rc.8")
	if err != nil {
		t.Fatal(err)
	}
	if engine != "v0.3.0-rc.8" || !maps.Equal(got, cacheRun) {
		t.Errorf("ClaimRun = %q %v, want v0.3.0-rc.8 %v", engine, got, cacheRun)
	}
}

// A reservation that waited in the queue is granted with its settings too.
func TestClaimRun_AQueuedPlaceIsGrantedWithItsRun(t *testing.T) {
	p := newPolledPool(t, 1, time.Minute, time.Minute)
	occupy(t, p, 1)
	r, err := p.ReserveRun(me, "", cacheRun)
	if err != nil {
		t.Fatal(err)
	}
	if r.Grant != nil {
		t.Fatal("a full pool granted at once")
	}
	p.Done()
	st, err := p.Poll(r.ID, me)
	if err != nil || st.Grant == nil {
		t.Fatalf("Poll after a slot freed: %+v %v", st, err)
	}
	if _, got, err := p.ClaimRun(st.Grant.Ticket, ""); err != nil || !maps.Equal(got, cacheRun) {
		t.Errorf("ClaimRun = %v %v, want %v", got, err, cacheRun)
	}
}

// A refused claim (another engine) leaves the settings with the ticket, and
// a reservation without settings hands back none.
func TestClaimRun_ARefusedClaimKeepsTheRunAndNoneIsNil(t *testing.T) {
	p := newPolledPool(t, 2, time.Minute, time.Minute)
	r, err := p.ReserveRun(me, "v0.3.0-rc.8", cacheRun)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.ClaimRun(r.Grant.Ticket, "v0.3.0-rc.7"); !errors.Is(err, ErrEngineMismatch) {
		t.Fatalf("ClaimRun with another engine: %v, want ErrEngineMismatch", err)
	}
	if _, got, err := p.ClaimRun(r.Grant.Ticket, ""); err != nil || !maps.Equal(got, cacheRun) {
		t.Errorf("after a refused claim: %v %v, want %v", got, err, cacheRun)
	}
	plain, err := p.ReserveEngine(me, "v0.3.0-rc.8")
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := p.ClaimRun(plain.Grant.Ticket, ""); err != nil || got != nil {
		t.Errorf("a reservation without settings: %v %v, want nil", got, err)
	}
}

// A ticket given back leaves no settings behind.
func TestClaimRun_ARetiredTicketLeavesNoRun(t *testing.T) {
	p := newPolledPool(t, 1, time.Minute, time.Minute)
	r, err := p.ReserveRun(me, "", cacheRun)
	if err != nil {
		t.Fatal(err)
	}
	p.Cancel(r.ID, me)
	p.mu.Lock()
	n := len(p.ticketRun)
	p.mu.Unlock()
	if n != 0 {
		t.Errorf("%d ticket run(s) left after the reservation was cancelled", n)
	}
}

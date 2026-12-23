package relayserver

import (
	"testing"

	"google.golang.org/grpc/codes"

	pb "github.com/wandering-compiler/plugins/cluster/gen/pb"
	"github.com/wandering-compiler/plugins/cluster/lib/refusal"
)

// A reservation's run settings reach the worker as the relay's custom
// values, one per key, and the caller's copies are dropped: a ticket holder
// cannot choose them. A reservation without settings forwards none.
func TestServer_TheRunSettingsReachTheWorkerAsTheRelaysWord(t *testing.T) {
	pool := poolWith(t, 2)
	s := configured(t, pool)
	s.Backends = NewBackends()
	srv := tunnelTo(t, s.Backends, "w")
	defer srv.Stop()
	c := serveManagement(t, s)
	pick := TicketPicker(pool, s.Backends, nil)

	r, err := c.ReserveTask(t.Context(), &pb.ReserveTaskReq{Run: map[string]string{"cache-versions": "3", "cache-ttl": "48h"}})
	if err != nil || r.GetGranted() == nil {
		t.Fatalf("ReserveTask with run settings = %v, %v; want a grant", r, err)
	}
	be, err := pickWith(pick, r.GetGranted().GetTicket())
	if err != nil {
		t.Fatal(err)
	}
	if got := be.Set["w17-cluster-run-cache-versions"]; got != "3" {
		t.Errorf("cache-versions forwarded as %q, want 3", got)
	}
	if got := be.Set["w17-cluster-run-cache-ttl"]; got != "48h" {
		t.Errorf("cache-ttl forwarded as %q, want 48h", got)
	}
	for _, k := range RunKeys {
		if !contains(be.Consumed, RunHeader(k)) {
			t.Errorf("the caller's %s is not dropped before forwarding", RunHeader(k))
		}
	}
	be.Release()

	plain, err := c.ReserveTask(t.Context(), &pb.ReserveTaskReq{})
	if err != nil || plain.GetGranted() == nil {
		t.Fatalf("ReserveTask = %v, %v", plain, err)
	}
	be, err = pickWith(pick, plain.GetGranted().GetTicket())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range RunKeys {
		if _, ok := be.Set[RunHeader(k)]; ok || !contains(be.Consumed, RunHeader(k)) {
			t.Errorf("a reservation without settings: set=%v consumed=%v", be.Set, be.Consumed)
		}
	}
	be.Release()
}

// A run setting the relay would not forward — an unknown key, an oversized
// value — refuses the reservation, and takes no slot.
func TestServer_ReserveTaskRefusesARunSettingItDoesNotForward(t *testing.T) {
	pool := poolWith(t, 1)
	s := configured(t, pool)
	c := serveManagement(t, s)
	for _, run := range []map[string]string{
		{"cache-size": "1"},
		{"cache-ttl": string(make([]byte, MaxRunValue+1))},
	} {
		_, err := c.ReserveTask(t.Context(), &pb.ReserveTaskReq{Run: run})
		wantRefusal(t, err, codes.InvalidArgument, refusal.RunSettingInvalid)
	}
	if st := pool.Stats(); st.Held() != 0 {
		t.Errorf("a refused reservation took a slot: %+v", st)
	}
}

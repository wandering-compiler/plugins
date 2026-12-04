package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/wandering-compiler/plugins/cluster/gen/pb"
	"github.com/wandering-compiler/plugins/cluster/lib/identity"
	"github.com/wandering-compiler/plugins/cluster/lib/relaydial"
	"github.com/wandering-compiler/plugins/cluster/lib/workerconn"
)

// freeAddr is a loopback address nothing listens on yet.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// probeRelay is a relay whose grants name an internal address that reaches
// its proxy and a public one that resolves nowhere — the stack a deploy
// checks — and the control plane's identity in a directory, as the deploy
// mounts it into the probe.
func probeRelay(t *testing.T, withWorker bool) (r *runningRelay, cpDir string) {
	t.Helper()
	cpDir = t.TempDir()
	cp, err := identity.LoadOrCreateIdentity(cpDir, "control-plane")
	if err != nil {
		t.Fatal(err)
	}
	proxy := freeAddr(t)
	r = startRelay(t, cp.Fingerprint, "--proxy-listen", proxy, "--internal-address", proxy, "--proxy-address", "relay.invalid:9000")
	if withWorker {
		mgmt := r.manage(t, relayConfig(cp))
		code, err := mgmt.IssueRegistrationCode(t.Context(), &pb.IssueRegistrationCodeReq{})
		if err != nil {
			t.Fatal(err)
		}
		states, _ := joinWorker(t, r, code.GetCode())
		awaitState(t, states, workerconn.Admitted)
		awaitStats(t, mgmt, "the worker's slots", func(st *pb.RelayStatsResp) bool { return st.GetCapacity() == 2 })
	}
	return r, cpDir
}

func runProbe(t *testing.T, r *runningRelay, cpDir string, extra ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	args := append([]string{"--management", r.at.management.String(), "--relay-fingerprint", r.fp, "--identity", cpDir}, extra...)
	err := probe(context.Background(), args, &out)
	return out.String(), err
}

// A lease end to end: granted to the control plane, dialled at the grant's
// internal address (the public one resolves nowhere), redeemed with a health
// call that a worker which registered only its own service answers — the
// library serves health for it — and the slot is back afterwards.
func TestProbe_TakesARealLease(t *testing.T) {
	quiet(t)
	r, cpDir := probeRelay(t, true)
	out, err := runProbe(t, r, cpDir)
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	if !strings.Contains(out, "probe: ok — a worker answered SERVING") {
		t.Errorf("output:\n%s", out)
	}
	cp, _ := identity.LoadOrCreateIdentity(cpDir, "control-plane")
	awaitStats(t, r.manage(t, relayConfig(cp)), "the probe's slot released", func(st *pb.RelayStatsResp) bool {
		return st.GetInUse() == 0 && st.GetReserved() == 0
	})
}

// With no worker the probe fails, naming why, within its wait.
func TestProbe_FailsWithoutAWorker(t *testing.T) {
	quiet(t)
	r, cpDir := probeRelay(t, false)
	start := time.Now()
	out, err := runProbe(t, r, cpDir, "--max-wait", "1s", "--timeout", "10s")
	if err == nil {
		t.Fatalf("probe succeeded with no worker:\n%s", out)
	}
	if time.Since(start) > 9*time.Second {
		t.Errorf("probe took %s, want its --max-wait", time.Since(start))
	}
}

// The probe acts as the control plane: a relay pinned to another certificate,
// or another identity, refuses it.
func TestProbe_RefusesAWrongPin(t *testing.T) {
	quiet(t)
	r, cpDir := probeRelay(t, false)
	other, err := identity.LoadOrCreateIdentity(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = probe(context.Background(), []string{"--management", r.at.management.String(), "--relay-fingerprint", other.Fingerprint, "--identity", cpDir, "--timeout", "10s", "--max-wait", "1s"}, &out)
	if err == nil {
		t.Fatal("probe accepted a relay that is not the pinned one")
	}
}

func TestProbe_FlagRefusals(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--management", "a:1", "--relay-fingerprint", "ab"},
		{"--management", "a:1", "--relay-fingerprint", "ab", "--identity", "/nope", "stray"},
		{"--management", "a:1", "--relay-fingerprint", "ab", "--identity", "/nope", "--max-wait", "2m"},
		{"--management", "a:1", "--relay-fingerprint", "ab", "--identity", "/nope"},
	} {
		if err := probe(context.Background(), args, &bytes.Buffer{}); err == nil {
			t.Errorf("probe %v: want an error", args)
		}
	}
}

func relayConfig(id identity.Identity) relaydial.Config {
	return relaydial.Config{ClientCertPEM: id.CertPEM, ClientKeyPEM: id.KeyPEM}
}

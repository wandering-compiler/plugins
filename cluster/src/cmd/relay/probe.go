package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/cluster/gen/pb"
	"github.com/wandering-compiler/plugins/cluster/lib/refusal"
	"github.com/wandering-compiler/plugins/cluster/lib/relaydial"
	"github.com/wandering-compiler/plugins/cluster/lib/relayserver"
)

// probe is `relay probe`: take one real lease, end to end, and fail when any
// hop of it fails — the check a deploy runs (plugin.yaml deploy.verify) once
// the relay, its worker and the project's new version are up, before traffic
// moves to that version:
//
//  1. as the control plane: dial the relay's management address pinned to its
//     fingerprint, with the control plane's certificate, and ScheduleTask;
//  2. as a caller: dial the address the grant names (its internal address
//     first, then the public one — relaydial.DialGranted, what every caller
//     does), pinned to the fingerprint in the grant;
//  3. redeem the ticket with a call the worker answers: grpc.health.v1, which
//     every worker serves (workerconn registers it unless the project did).
//
// Run where the project's callers run, it proves what a worker that is merely
// admitted does not: on 2026-11-20 a worker was admitted, the deploy green,
// and no caller in the stack could reach the relay.
//
// It sends no ban set: the control plane's ban list is the control plane's to
// send, and an empty one would lift every ban on the relay.
func probe(ctx context.Context, args []string, out io.Writer) error {
	var management, fingerprint, dir, name, label string
	var maxWait, timeout time.Duration
	fs := flag.NewFlagSet("relay probe", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&management, "management", "", "the relay's management address, as the control plane dials it (host:port)")
	fs.StringVar(&fingerprint, "relay-fingerprint", "", "the relay's certificate fingerprint, as the control plane pins it")
	fs.StringVar(&dir, "identity", "", "directory holding the control plane's identity (<name>.crt / <name>.key)")
	fs.StringVar(&name, "name", "control-plane", "file name of the control plane's identity in --identity")
	fs.StringVar(&label, "label", "w17-deploy-probe", "the label of the probe's task, in the relay's log")
	fs.DurationVar(&maxWait, "max-wait", 60*time.Second, "how long the task may wait for a free slot")
	fs.DurationVar(&timeout, "timeout", 90*time.Second, "the whole probe's deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("probe: unexpected argument %q", fs.Arg(0))
	}
	if strings.TrimSpace(management) == "" || strings.TrimSpace(fingerprint) == "" || strings.TrimSpace(dir) == "" {
		return errors.New("probe: --management, --relay-fingerprint and --identity are required")
	}
	if maxWait < time.Second || maxWait >= timeout {
		return fmt.Errorf("probe: --max-wait %s must be at least 1s and below --timeout %s", maxWait, timeout)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, name+".crt"))
	if err != nil {
		return fmt.Errorf("probe: the control plane's certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, name+".key"))
	if err != nil {
		return fmt.Errorf("probe: the control plane's key: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()

	mc, err := relaydial.Dial(relaydial.Config{ClientCertPEM: certPEM, ClientKeyPEM: keyPEM}, management, fingerprint)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	defer func() { _ = mc.Close() }()
	// The wait is bounded here, as the control plane's handler bounds it
	// (a relay holds a queued task for as long as its caller stays).
	schedCtx, schedCancel := context.WithTimeout(ctx, maxWait)
	defer schedCancel()
	stream, err := pb.NewClusterServiceClient(mc).ScheduleTask(schedCtx, &pb.ScheduleTaskReq{Label: label, MaxWaitSeconds: int32(maxWait / time.Second)})
	if err != nil {
		return fmt.Errorf("probe: ScheduleTask at %s: %w", management, err)
	}
	var g *pb.TaskGranted
	for g == nil {
		ev, err := stream.Recv()
		if err != nil {
			return fmt.Errorf("probe: ScheduleTask at %s (as the control plane): %w%s", management, err, hint(err))
		}
		if q := ev.GetQueued(); q != nil {
			_, _ = fmt.Fprintf(out, "probe: queued at position %d\n", q.GetPosition())
		}
		g = ev.GetGranted()
	}
	_, _ = fmt.Fprintf(out, "probe: granted — internal address %q, address %q\n", g.GetInternalAddress(), g.GetAddress())

	cc, err := relaydial.DialGranted(ctx, g)
	if err != nil {
		return fmt.Errorf("probe: no address of the grant is reachable from here, where the project's callers run: %w", err)
	}
	defer func() { _ = cc.Close() }()
	call := metadata.AppendToOutgoingContext(ctx, relayserver.TicketHeader, g.GetTicket())
	resp, err := healthpb.NewHealthClient(cc).Check(call, &healthpb.HealthCheckRequest{})
	switch {
	case err == nil:
		_, _ = fmt.Fprintf(out, "probe: ok — a worker answered %s through the relay in %s\n", resp.GetStatus(), time.Since(start).Round(time.Millisecond))
		return nil
	case status.Code(err) == codes.Unimplemented && refusal.ReasonOf(err) == "":
		// The worker's own server answered: it serves no health (a worker
		// built on a workerconn from before it registered one). The lease
		// worked all the same — a call reached the worker and came back.
		_, _ = fmt.Fprintf(out, "probe: ok — a worker answered (it serves no grpc.health.v1) through the relay in %s\n", time.Since(start).Round(time.Millisecond))
		return nil
	}
	return fmt.Errorf("probe: the ticket's call did not come back from a worker: %w%s", err, hint(err))
}

// hint names the likely cause of a refusal the relay explains by reason.
func hint(err error) string {
	switch refusal.ReasonOf(err) {
	case refusal.NoWorker:
		return " — no worker is attached to the relay"
	case refusal.RelayMisconfigured:
		return " — the relay's proxy address or certificate is not set"
	}
	if status.Code(err) == codes.DeadlineExceeded {
		return " — no slot became free in time: is a worker attached, with slots?"
	}
	return ""
}

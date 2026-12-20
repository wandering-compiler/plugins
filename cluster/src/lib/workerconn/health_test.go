package workerconn

import (
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// Every worker answers grpc.health.v1 — what a deploy's `relay probe`
// redeems its ticket with — and the project's own health service wins
// instead of panicking on a second registration.
func TestRegisterHealth(t *testing.T) {
	srv := grpc.NewServer()
	registerHealth(srv)
	if _, ok := srv.GetServiceInfo()[healthpb.Health_ServiceDesc.ServiceName]; !ok {
		t.Fatal("a worker that registered nothing serves no health")
	}

	own := grpc.NewServer()
	healthpb.RegisterHealthServer(own, health.NewServer())
	registerHealth(own) // would panic on a duplicate registration
}

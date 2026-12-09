package handlers

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// steppedStore is digestStore whose token row stepped up at a known moment.
type steppedStore struct {
	digestStore
	at *timestamppb.Timestamp
}

func (s *steppedStore) GetUserByTokenWithPermissions(ctx context.Context, in *pb.GetUserByTokenWithPermissionsReq, o ...grpc.CallOption) (*pb.GetUserByTokenWithPermissionsResp, error) {
	r, err := s.digestStore.GetUserByTokenWithPermissions(ctx, in, o...)
	if r != nil {
		r.SteppedUpAt = s.at
	}
	return r, err
}

func (s *steppedStore) GetTokenWithType(ctx context.Context, in *pb.GetTokenWithTypeReq, o ...grpc.CallOption) (*pb.GetTokenWithTypeResp, error) {
	r, err := s.digestStore.GetTokenWithType(ctx, in, o...)
	if r != nil {
		r.SteppedUpAt = s.at
	}
	return r, err
}

// Authenticate reports when the caller's SESSION stepped up, which the
// gateway enforces an endpoint's step_up on; never for an API token, whose
// row has no session behind it, and 0 for a session that never stepped up.
func TestAuthenticate_ReportsWhenTheSessionSteppedUp(t *testing.T) {
	plain, digest, err := newBearerToken()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	for _, rc := range []struct {
		name    string
		resolve func(context.Context, *AuthServiceHandler, string) (*authPrincipal, error)
		kind    pb.TokenType
		stamp   *timestamppb.Timestamp
		want    int64
	}{
		{"session resolver", resolvePrincipalSession, pb.TokenType_TOKEN_TYPE_SESSION, timestamppb.New(at), at.Unix()},
		{"realm-aware resolver, session", resolvePrincipalRealmAware, pb.TokenType_TOKEN_TYPE_SESSION, timestamppb.New(at), at.Unix()},
		{"realm-aware resolver, API token", resolvePrincipalRealmAware, pb.TokenType_TOKEN_TYPE_API, timestamppb.New(at), 0},
		{"a session that never stepped up", resolvePrincipalSession, pb.TokenType_TOKEN_TYPE_SESSION, nil, 0},
	} {
		t.Run(rc.name, func(t *testing.T) {
			pinResolver(t, rc.resolve)
			h := &AuthServiceHandler{Query: &steppedStore{digestStore: digestStore{tokenHash: digest, kind: rc.kind}, at: rc.stamp}, Mutation: &touchRecorder{}}
			resp, err := bareAuthenticate(t, h, plain)
			if err != nil {
				t.Fatal(err)
			}
			if got := resp.GetSteppedUpAt(); got != rc.want {
				t.Errorf("stepped_up_at = %d, want %d", got, rc.want)
			}
		})
	}
}

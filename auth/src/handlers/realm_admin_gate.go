package handlers

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// realmAdminGate is the gate of the admin's realm-wide account methods, the
// one the backoffice's invitation has: only under the endpoint ACL (a method
// nothing binds says nobody may call it, so nobody does), and from inside an
// organization only for a caller holding it realm-wide.
//
// Staged by both features that use it, admin_accounts and admin_realm_roles
// (plugin.yaml), so giving an existing account a realm-wide role does not
// require account creation, its table and its public setup endpoint.
func (h *AuthServiceHandler) realmAdminGate(ctx context.Context, feature, method string) error {
	if realmAdminInsideOrg != nil {
		if err := realmAdminInsideOrg(ctx, h, feature, method); err != nil {
			return err
		}
	}
	if !lockGatesCall(ctx, h.Lock, pb.AuthService_ServiceDesc.ServiceName, method) {
		return status.Error(codes.PermissionDenied, feature+": "+method+" needs the endpoint ACL — it is not in the lock")
	}
	return nil
}

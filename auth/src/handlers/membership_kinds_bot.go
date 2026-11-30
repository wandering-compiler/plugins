package handlers

import (
	"context"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// What membership_kinds adds to machine accounts in a realm with
// organizations, staged only when service_account, org_membership and
// membership_kinds are all on: a bot's membership has a kind, so a gateway
// that admits only some kinds of membership admits the bot too.
//
// The kind is the one CreateBot names, held to what the operator may hand
// out exactly as an invitation's is (checkKindWithinCaller). Without one, the
// bot joins with the operator's own kind in the organization: an operator on
// the staff surface creates a bot that works on the staff surface. An
// operator from outside the organization (a backoffice admin) has no kind to
// pass on, and the bot then has none, as before.
func init() {
	kindOfBot = func(ctx context.Context, h *AuthServiceHandler, operatorID, orgID string, req *pb.CreateBotReq) (func(*pb.AddOrgMembershipReq), error) {
		kind := req.GetKind()
		table, err := h.audienceTable()
		if err != nil {
			return nil, err
		}
		gated := false
		for _, a := range table {
			gated = gated || len(a.kinds) > 0
		}
		if kind == "" && !gated {
			// No audience admits by kind: a bot of no kind is admitted
			// everywhere it was before.
			return nil, nil
		}
		if kind != "" {
			if err := checkKindWithinCaller(ctx, h, operatorID, orgID, kind, true); err != nil {
				return nil, err
			}
		} else {
			// The operator's own kind is not one they hand out: it is the
			// one they already hold, and an audience whose `invites` leaves
			// out its own kinds must not keep its operators from making
			// machine accounts that work beside them.
			_, all, err := admittedOrgs(ctx, h, operatorID, nil)
			if err != nil {
				return nil, err
			}
			if m := orgByID(all, orgID); m != nil {
				kind = m.GetMembershipKind()
			}
		}
		return func(add *pb.AddOrgMembershipReq) { add.Kind = kind }, nil
	}
}

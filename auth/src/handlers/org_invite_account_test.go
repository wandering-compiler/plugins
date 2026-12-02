package handlers

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// accountInviteMock is realmInviteMock with accounts to invite: a person, a
// disabled and an erased one, and a machine account.
type accountInviteMock struct {
	*realmInviteMock
	users map[string]*pb.User
}

func (m accountInviteMock) GetUserById(_ context.Context, in *pb.GetUserByIdReq, _ ...grpc.CallOption) (*pb.GetUserByIdResp, error) {
	u, ok := m.users[in.GetUserId()]
	if !ok {
		return nil, status.Error(codes.NotFound, "no user")
	}
	return &pb.GetUserByIdResp{User: u}, nil
}

func accountInviteHandler() (*AuthServiceHandler, accountInviteMock) {
	h, inner := realmInviteHandler(true)
	m := accountInviteMock{realmInviteMock: inner, users: map[string]*pb.User{
		"u-alice": {Id: "u-alice", Email: "alice@acme.example"},
		"u-off":   {Id: "u-off", Email: "off@acme.example", DisabledAt: timestamppb.Now()},
		"u-gone":  {Id: "u-gone", Email: "erased-u-gone@erased.invalid", DisabledAt: timestamppb.Now(), ErasedAt: timestamppb.Now()},
		"u-bot":   {Id: "u-bot", Email: "ci@acme.example", Kind: pb.AccountKind_BOT},
	}}
	h.Query, h.Mutation = m, m
	return h, m
}

// The backoffice invites an existing account: the invitation is bound to the
// account's current address. Exactly one of email and user_id; an unknown, a
// disabled, an erased and a machine account are refused with nothing written.
func TestInviteToOrgAdmin_AnExistingAccount(t *testing.T) {
	h, m := accountInviteHandler()
	ops := ctxWithCaller("ops")
	resp, err := h.InviteToOrgAdmin(ops, &pb.InviteToOrgReq{Org: "acme", UserId: "u-alice", Role: "member"})
	if err != nil || m.storedEmail != "alice@acme.example" || m.storedOrg != "org-acme" || resp.GetToken() == "" {
		t.Fatalf("an account: err = %v, stored %q in %q, token %q — want alice's address in org-acme and a link", err, m.storedEmail, m.storedOrg, resp.GetToken())
	}

	for _, c := range []struct {
		name string
		req  *pb.InviteToOrgReq
		code string
		want codes.Code
	}{
		{"both an address and an account", &pb.InviteToOrgReq{Org: "acme", Email: "x@acme.example", UserId: "u-alice", Role: "member"}, CodeInviteEmailOrAccount, codes.InvalidArgument},
		{"an unknown account", &pb.InviteToOrgReq{Org: "acme", UserId: "u-nobody", Role: "member"}, CodeInviteAccountUnknown, codes.NotFound},
		{"a disabled account", &pb.InviteToOrgReq{Org: "acme", UserId: "u-off", Role: "member"}, CodeInviteAccountDisabled, codes.FailedPrecondition},
		{"an erased account", &pb.InviteToOrgReq{Org: "acme", UserId: "u-gone", Role: "member"}, CodeInviteAccountDisabled, codes.FailedPrecondition},
		{"a machine account", &pb.InviteToOrgReq{Org: "acme", UserId: "u-bot", Role: "member"}, CodeInviteAccountMachine, codes.FailedPrecondition},
	} {
		h, m := accountInviteHandler()
		_, err := h.InviteToOrgAdmin(ops, c.req)
		if refusalCodeOf(err) != c.code || status.Code(err) != c.want || m.storedOrg != "" {
			t.Errorf("%s: err = %v, stored in %q — want %v %s and nothing written", c.name, err, m.storedOrg, c.want, c.code)
		}
	}

	// A member's InviteToOrg does not invite accounts: the field would
	// otherwise be ignored and the invitation silently open.
	h, m = accountInviteHandler()
	if _, err := h.InviteToOrg(ctxWithCallerInOrg("u1", "org-1"), &pb.InviteToOrgReq{UserId: "u-alice", Role: "member"}); refusalCodeOf(err) != CodeInviteEmailOrAccount || m.storedOrg != "" {
		t.Errorf("InviteToOrg naming an account: err = %v, stored in %q — want %s and nothing", err, m.storedOrg, CodeInviteEmailOrAccount)
	}
}

// backoffice_invite_hide_account_link: with acceptance from the person's own
// list, an invitation bound to an account answers no link — and only that
// one: an address's invitation, and any without the list, still answers it.
func TestInviteToOrgAdmin_HidesTheLinkOfAnAccountsInvitation(t *testing.T) {
	saved := inviteAcceptFromListStaged
	t.Cleanup(func() { inviteAcceptFromListStaged = saved })
	ops := ctxWithCaller("ops")
	account := &pb.InviteToOrgReq{Org: "acme", UserId: "u-alice", Role: "member"}

	inviteAcceptFromListStaged = true
	h, m := accountInviteHandler()
	h.HideAccountInviteLink = true
	resp, err := h.InviteToOrgAdmin(ops, account)
	if err != nil || resp.GetToken() != "" || m.storedHash == "" {
		t.Errorf("an account's invitation: err = %v, token %q, stored hash %q — want no link answered and the invitation written", err, resp.GetToken(), m.storedHash)
	}
	if resp, err := h.InviteToOrgAdmin(ops, &pb.InviteToOrgReq{Org: "acme", Email: "new@acme.example", Role: "member"}); err != nil || resp.GetToken() == "" {
		t.Errorf("an address's invitation: err = %v, token %q — want its link", err, resp.GetToken())
	}

	h, _ = accountInviteHandler()
	if resp, err := h.InviteToOrgAdmin(ops, account); err != nil || resp.GetToken() == "" {
		t.Errorf("the option off: err = %v, token %q — want the link", err, resp.GetToken())
	}

	inviteAcceptFromListStaged = false
	h, _ = accountInviteHandler()
	h.HideAccountInviteLink = true
	if resp, err := h.InviteToOrgAdmin(ops, account); err != nil || resp.GetToken() == "" {
		t.Errorf("without invite_accept_from_list: err = %v, token %q — want the link, the only way to accept", err, resp.GetToken())
	}
}

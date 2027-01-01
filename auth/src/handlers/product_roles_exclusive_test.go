package handlers

import (
	"slices"
	"testing"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
)

// alpha's client signs, the advisor does not and may still hand the client's
// role out (`assigns`); the reader holds the client's ordinary part only; the
// peer's role assigns the client's without holding its ordinary part. The
// products' list leaves the exclusive permission out, as codegen writes it.
const exclusiveRoles = `{"roles":[
 {"product":"alpha","key":"client","name":"Client","org_scoped":true,"permissions":["o.Q.List","c.M.Sign"]},
 {"product":"alpha","key":"advisor","name":"Advisor","org_scoped":true,"permissions":["o.Q.List","o.M.Edit"]},
 {"product":"alpha","key":"reader","name":"Reader","org_scoped":true,"permissions":["o.Q.List"]},
 {"product":"alpha","key":"peer","name":"Peer","org_scoped":true,"permissions":["o.M.Edit"]},
 {"product":"alpha","key":"admin","name":"Admin","org_scoped":true,"permissions":["c.M.Sign","o.M.Edit","o.Q.List"]}],
 "products":{"alpha":["o.M.Edit","o.Q.List"]}}`

const exclusiveRules = `[
 {"product":"alpha","key":"client","exclusive":["c.M.Sign"]},
 {"product":"alpha","key":"advisor","assigns":["client"]},
 {"product":"alpha","key":"peer","assigns":["client"]}]`

func exclusiveHandler(t *testing.T) (*AuthServiceHandler, *defsMock) {
	t.Helper()
	h, m := defsHandler(t)
	h.ProductRolesTable, h.ExclusiveProductRoles = exclusiveRoles, exclusiveRules
	if err := parseProductRoleCatalogue(h); err != nil {
		t.Fatal(err)
	}
	return h, m
}

// holdsOnly makes user hold alpha's role in org-a and nothing else.
func holdsOnly(m *defsMock, user, role string) {
	m.grants = []*pb.ProductRoleGrantRow{{Id: "g-x", UserId: user, OrgId: "org-a", Product: "alpha", RoleKey: role}}
}

// A role's exclusive permission is no obstacle to a caller whose role assigns
// it and who holds the rest; holding the ordinary part alone is not enough —
// a reader would otherwise give the client's role to themselves.
func TestExclusivePermissions_WhoHandsTheRoleOut(t *testing.T) {
	for _, c := range []struct {
		caller, gives string
		ok            bool
	}{
		{"advisor", "client", true},
		{"admin", "client", true},
		{"client", "client", true}, // holds all of it, as for any role
		{"reader", "client", false},
		{"peer", "client", false},   // assigns it, but lacks its ordinary part
		{"advisor", "admin", false}, // admin's Sign is not exclusive to admin
	} {
		for _, user := range []string{"alice", "bob"} { // oneself and another
			h, m := exclusiveHandler(t)
			holdsOnly(m, "alice", c.caller)
			_, err := h.AssignOrgProductRole(whoAmICtx("alice", "org-a"), &pb.OrgProductRoleReq{UserId: user, Product: "alpha", RoleKey: c.gives})
			if c.ok && err != nil {
				t.Errorf("%s giving %s to %s: %v", c.caller, c.gives, user, err)
			}
			if !c.ok && refusalCodeOf(err) != CodeProductRoleAbove {
				t.Errorf("%s giving %s to %s: err = %v, want %s", c.caller, c.gives, user, err, CodeProductRoleAbove)
			}
		}
	}
}

// Assigning the client's role gives the advisor none of its permissions, and
// counts only where the advisor's own role does: outside the organization's
// plan it assigns nothing.
func TestExclusivePermissions_AssigningIsNotHolding(t *testing.T) {
	h, m := exclusiveHandler(t)
	holdsOnly(m, "alice", "advisor")
	resp, err := answer(t, h, "alice", "org-a", "alpha")
	if err != nil || slices.Contains(resp.GetProductRoles(), "c.M.Sign") {
		t.Errorf("the advisor is answered %v (%v), want no Sign", resp.GetProductRoles(), err)
	}
	m.plan = nil
	_, err = h.AssignOrgProductRole(whoAmICtx("alice", "org-a"), &pb.OrgProductRoleReq{UserId: "bob", Product: "alpha", RoleKey: "client"})
	if refusalCodeOf(err) != CodeProductRoleAbove {
		t.Errorf("outside the plan: err = %v, want %s", err, CodeProductRoleAbove)
	}
}

// The identity's own roles carry no exclusive permission: a definition naming
// one is refused, and one written before the product made it exclusive stops
// granting it, and stops listing it.
func TestExclusivePermissions_NotInTheIdentitysOwnRoles(t *testing.T) {
	h, m := exclusiveHandler(t)
	if _, err := h.DefineProductRole(whoAmICtx("ops", ""), &pb.DefineProductRoleReq{Key: "signer", Name: "Signer", Permissions: []string{"alpha:c.M.Sign"}}); refusalCodeOf(err) != CodeProductPermissionUnknown {
		t.Errorf("defining a role with an exclusive permission: err = %v, want %s", err, CodeProductPermissionUnknown)
	}
	m.defs = []*pb.ProductRoleDefRow{{Id: "d-1", Key: "old", Name: "Old", OrgScoped: true, Permissions: "alpha:c.M.Sign,alpha:o.Q.List"}}
	m.grants = []*pb.ProductRoleGrantRow{{Id: "g-x", UserId: "bob", OrgId: "org-a", Product: identityRoleProduct, RoleKey: "old"}}
	if resp, err := answer(t, h, "bob", "org-a", "alpha"); err != nil || !slices.Equal(resp.GetProductRoles(), []string{"o.Q.List"}) {
		t.Errorf("a role defined before: %v (%v), want o.Q.List alone", resp.GetProductRoles(), err)
	}
	list, err := h.ListProductRoles(whoAmICtx("bob", "org-a"), &pb.ListProductRolesReq{Product: identityRoleProduct})
	if err != nil || len(list.GetRoles()) != 1 || !slices.Equal(list.GetRoles()[0].GetPermissions(), []string{"alpha:o.Q.List"}) {
		t.Errorf("the catalogue lists %v (%v), want what the role grants", list.GetRoles(), err)
	}
	// Giving it asks for what it was written with: a reader holding all it
	// grants today would otherwise gain Sign the day the product drops
	// `exclusive`.
	m.grants = append(m.grants, &pb.ProductRoleGrantRow{Id: "g-y", UserId: "alice", OrgId: "org-a", Product: "alpha", RoleKey: "reader"})
	if _, err := h.AssignOrgProductRole(whoAmICtx("alice", "org-a"), &pb.OrgProductRoleReq{UserId: "alice", Product: identityRoleProduct, RoleKey: "old"}); refusalCodeOf(err) != CodeProductRoleAbove {
		t.Errorf("a reader taking the role written with Sign: err = %v, want %s", err, CodeProductRoleAbove)
	}
}

// The generated rules refuse to boot when they do not parse or name a role
// the catalogue lacks: silently dropped, an exclusive permission would be
// anyone's.
func TestExclusivePermissions_ABadTableRefusesToBoot(t *testing.T) {
	for _, raw := range []string{"{", `[{"product":"alpha","key":"gone","exclusive":["c.M.Sign"]}]`} {
		h, _ := defsHandler(t)
		h.ProductRolesTable, h.ExclusiveProductRoles = exclusiveRoles, raw
		if err := parseProductRoleCatalogue(h); err == nil {
			t.Errorf("%s: booted", raw)
		}
	}
}

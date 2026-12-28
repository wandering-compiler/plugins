package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The manifest's `auth_methods:` is what codegen holds a declared auth model
// to, and it is written by hand: a name that is no rpc of the service rules
// nothing out, and a method left out may be granted to every account without
// a word. These tests hold the lists to the service and to the handlers.

var (
	protoRPC         = regexp.MustCompile(`(?m)^\s*rpc (\w+)`)
	manifestListKey  = regexp.MustCompile(`^  (\w+):(.*)$`)
	manifestListItem = regexp.MustCompile(`^    - (\w+)$`)
	manifestComment  = regexp.MustCompile(`^\s*#`)
	// orgSubject: the rpc names an organization, its accounts and teams, or the
	// realm's catalogue of roles, products and packages.
	orgSubject = regexp.MustCompile(`Org|Bot|Team|Product|Role|ServiceAccount`)
	readRPC    = regexp.MustCompile(`^(Get|List)`)
)

// ownOrgMethods change something about an organization and are still the
// person's own: they act on an invitation addressed to the caller, or create
// an organization, which `org_creation: self_serve` gives to every account.
var ownOrgMethods = []string{"AcceptOrgInvite", "AcceptMyOrgInvite", "CreateOrganization"}

// gatedThroughAHook reach the ACL gate through a function value another
// feature's file sets (adminMachineAccounts), which the call graph below
// does not follow.
var gatedThroughAHook = []string{"CreateServiceAccount", "IssueServiceAccountToken"}

func manifestAuthMethods(t *testing.T) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "plugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(b), "\nauth_methods:\n")
	if !ok {
		t.Fatal("plugin.yaml has no auth_methods: block")
	}
	out, key := map[string][]string{}, ""
	for _, line := range strings.Split(block, "\n") {
		if manifestComment.MatchString(line) {
			continue
		}
		if m := manifestListItem.FindStringSubmatch(line); m != nil {
			out[key] = append(out[key], m[1])
			continue
		}
		m := manifestListKey.FindStringSubmatch(line)
		if m == nil {
			break
		}
		key = m[1]
		for _, n := range strings.Split(strings.Trim(strings.TrimSpace(m[2]), "[]"), ",") {
			if n = strings.TrimSpace(n); n != "" {
				out[key] = append(out[key], n)
			}
		}
	}
	for _, k := range []string{"org_held", "lock_gated", "sign_up"} {
		if len(out[k]) == 0 {
			t.Fatalf("auth_methods.%s reads as empty", k)
		}
	}
	return out
}

func authServiceRPCs(t *testing.T) []string {
	t.Helper()
	return protoRPCs(t, "business", "auth_service.proto")
}

func protoRPCs(t *testing.T, elem ...string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "proto"}, elem...)...))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range protoRPC.FindAllStringSubmatch(string(b), -1) {
		out = append(out, m[1])
	}
	if len(out) < 50 {
		t.Fatalf("read %d rpcs of %v: the pattern is broken", len(out), elem)
	}
	return out
}

func TestAuthMethods_EveryNameIsAnRPC(t *testing.T) {
	// A surface can bind the storage services' methods too.
	rpcs := slices.Concat(authServiceRPCs(t), protoRPCs(t, "mutations", "auth_mutation.proto"), protoRPCs(t, "queries", "auth_query.proto"))
	for key, names := range manifestAuthMethods(t) {
		for _, n := range names {
			if !slices.Contains(rpcs, n) {
				t.Errorf("auth_methods.%s names %s, which no service of the plugin has", key, n)
			}
		}
	}
}

func TestAuthMethods_EveryOrganizationWriteIsOrgHeld(t *testing.T) {
	held := manifestAuthMethods(t)["org_held"]
	for _, n := range slices.Concat(authServiceRPCs(t), protoRPCs(t, "mutations", "auth_mutation.proto")) {
		if !orgSubject.MatchString(n) || readRPC.MatchString(n) || slices.Contains(ownOrgMethods, n) {
			continue
		}
		if !slices.Contains(held, n) {
			t.Errorf("%s changes an organization or the realm's catalogue and is not in auth_methods.org_held: a role every account gets could grant it and codegen would not object", n)
		}
	}
}

// lock_gated is exactly the org-held methods whose handler reaches
// lockGatesCall: one listed without the gate could be published without an
// ACL and answer anyone, one left out is refused although it answers nobody.
func TestAuthMethods_LockGatedIsWhatTheHandlersGate(t *testing.T) {
	calls := packageCalls(t)
	lists := manifestAuthMethods(t)
	for _, n := range lists["org_held"] {
		gated := slices.Contains(gatedThroughAHook, n) || reaches(calls, n, "lockGatesCall", map[string]bool{})
		listed := slices.Contains(lists["lock_gated"], n)
		if gated && !listed {
			t.Errorf("%s refuses a call the ACL lock does not gate, and is not in auth_methods.lock_gated", n)
		}
		if !gated && listed {
			t.Errorf("auth_methods.lock_gated names %s, whose handler has no ACL gate", n)
		}
	}
}

// packageCalls maps every function of the package to the names it calls.
func packageCalls(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := c.Fun.(type) {
				case *ast.Ident:
					out[fd.Name.Name] = append(out[fd.Name.Name], fun.Name)
				case *ast.SelectorExpr:
					// h.method only: h.Query.X and other packages' functions
					// are not this package's.
					if x, ok := fun.X.(*ast.Ident); ok && x.Name == "h" {
						out[fd.Name.Name] = append(out[fd.Name.Name], fun.Sel.Name)
					}
				}
				return true
			})
		}
	}
	return out
}

func reaches(calls map[string][]string, from, to string, seen map[string]bool) bool {
	if seen[from] {
		return false
	}
	seen[from] = true
	for _, c := range calls[from] {
		if c == to || reaches(calls, c, to, seen) {
			return true
		}
	}
	return false
}

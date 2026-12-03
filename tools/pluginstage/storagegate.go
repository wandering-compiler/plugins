package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// # A storage call from a file staged without the rpc it calls
//
// A storage rpc (one with `(w17.db.method)`) is staged by its
// `plugin_feature_rpc` (or its service's `plugin_feature_svc`); an activation
// without that feature generates a Query / Mutation client without the
// method. A hand-written file that calls `h.Query.<Rpc>` or
// `h.Mutation.<Rpc>` then fails to compile in every activation that stages
// the file and not the rpc: "h.Query.GetX undefined".
//
// The author tree never notices, and neither did the identifier check, which
// sees Go declarations, not a generated client's methods. auth's always-staged
// files called rpcs gated on default-on features, so switching one of them
// off broke the bundle.

// storageRPC is a storage rpc's staging: the service it is in and the
// feature that stages it ("" = always).
type storageRPC struct {
	service, feature string
}

// checkStorageCalls reports every `.Query.<Rpc>(` / `.Mutation.<Rpc>(` call
// in a file some valid activation stages without the rpc.
func checkStorageCalls(dir string, gates map[string]*stagedWhen, inReach func(from, decl *stagedWhen) bool) error {
	rpcs, err := scanStorageRPCs(filepath.Join(dir, "proto"))
	if err != nil || len(rpcs) == 0 {
		return err
	}
	calls, err := scanStorageCalls(filepath.Join(dir, "src"))
	if err != nil {
		return err
	}
	var problems []string
	files := make([]string, 0, len(calls))
	for f := range calls {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, file := range files {
		for _, c := range calls[file] {
			var gate *stagedWhen
			var feature string
			found := false
			for _, r := range rpcs[c.method] {
				if !strings.HasSuffix(r.service, c.client) {
					continue
				}
				found = true
				if r.feature == "" {
					gate, feature = nil, ""
					break
				}
				gate, feature = &stagedWhen{anyOf: []string{r.feature}}, r.feature
			}
			if !found || gate == nil || inReach(gates[file], gate) {
				continue
			}
			problems = append(problems, fmt.Sprintf("  src/%s:%d calls %s.%s (staged with %s); the file is %s",
				file, c.line, c.client, c.method, feature, describe(gates[file])))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("a file calls a storage rpc it can be staged without:\n%s\n\n"+
		"  An activation that stages the file and not the rpc generates a client\n"+
		"  without the method, and the bundle does not compile.\n\n"+
		"  fix: move the call into a file staged with the rpc's feature (a hook the\n"+
		"  feature's file sets, as feature_marks.go does), or gate the rpc on\n"+
		"  something every activation of the file has",
		strings.Join(problems, "\n"))
}

// scanStorageRPCs maps a storage rpc's name to where it is and what stages it.
func scanStorageRPCs(protoDir string) (map[string][]storageRPC, error) {
	out := map[string][]storageRPC{}
	err := filepath.WalkDir(protoDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && p == protoDir {
				return fs.SkipDir
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".proto") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		src := reLineCommnt.ReplaceAllString(string(raw), "")
		for _, s := range reService.FindAllStringSubmatchIndex(src, -1) {
			svcName := src[s[2]:s[3]]
			svc := block(src, s[1]-1)
			svcFeature := ""
			if g := reServiceGate.FindStringSubmatch(svc); g != nil {
				svcFeature = g[1]
			}
			for _, m := range reRPC.FindAllStringSubmatchIndex(svc, -1) {
				body := rpcBody(svc, m[1])
				if !strings.Contains(body, "w17.db.method") {
					continue
				}
				feature := svcFeature
				if g := reRPCGate.FindStringSubmatch(body); g != nil {
					feature = g[1]
				}
				rpc := svc[m[2]:m[3]]
				out[rpc] = append(out[rpc], storageRPC{service: svcName, feature: feature})
			}
		}
		return nil
	})
	return out, err
}

// storageCall is one `<x>.Query.<Rpc>(` or `<x>.Mutation.<Rpc>(` in a file.
type storageCall struct {
	client, method string
	line           int
}

// scanStorageCalls finds the storage calls in every non-test Go file under
// root, keyed by the file's path relative to root.
func scanStorageCalls(root string) (map[string][]storageCall, error) {
	out := map[string][]storageCall{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == root {
				return fs.SkipDir
			}
			return err
		}
		if d.IsDir() {
			if d.Name() == "gen" || d.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return fmt.Errorf("%s: %w", path, perr)
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			inner, ok := sel.X.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if client := inner.Sel.Name; client == "Query" || client == "Mutation" {
				out[rel] = append(out[rel], storageCall{client: client, method: sel.Sel.Name, line: fset.Position(call.Pos()).Line})
			}
			return true
		})
		return nil
	})
	return out, err
}

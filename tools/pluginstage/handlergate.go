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

// # An rpc whose handler is not staged with it
//
// A business rpc (one with no `(w17.db.method)`: its body is Go) is staged by
// its `plugin_feature_rpc` (or its service's `plugin_feature_svc`), and the
// generated server interface asks the plugin's `<Service>Handler` for every
// staged rpc. The method that answers it lives in a Go file with a staging
// rule of its own. When some activation stages the rpc and none of the files
// declaring its method, the bundle does not compile: "*AuthServiceHandler does
// not implement AuthServiceServer (missing method …)".
//
// The author tree never notices — every file is there at once. auth's
// CreateServiceAccount went out gated on admin_accounts with its handler in a
// file staged only with admin_accounts AND service_account, so every project
// enabling admin_accounts alone failed its build.
//
// A handler type that embeds `Unimplemented<Service>Server` answers a missing
// method itself, so its service is not checked.

// checkHandlers reports every business rpc some valid activation stages
// without a file declaring its handler method.
func checkHandlers(dir string, gates map[string]*stagedWhen, requires map[string][]string, conflicts map[[2]string]bool) error {
	methods, embedsUnimplemented, err := scanHandlerMethods(filepath.Join(dir, "src"))
	if err != nil {
		return err
	}
	var protos []string
	if err := filepath.WalkDir(filepath.Join(dir, "proto"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".proto") {
			protos = append(protos, p)
		}
		return nil
	}); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	sort.Strings(protos)

	var problems []string
	for _, p := range protos {
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		src := reLineCommnt.ReplaceAllString(string(raw), "")
		for _, s := range reService.FindAllStringSubmatchIndex(src, -1) {
			svcName := src[s[2]:s[3]]
			handler := svcName + "Handler"
			if _, known := methods[handler]; !known || embedsUnimplemented[handler] {
				continue // no Go handler type, or one that answers every rpc
			}
			svc := block(src, s[1]-1)
			svcFeature := ""
			if g := reServiceGate.FindStringSubmatch(svc); g != nil {
				svcFeature = g[1]
			}
			for _, m := range reRPC.FindAllStringSubmatchIndex(svc, -1) {
				body := rpcBody(svc, m[1])
				if strings.Contains(body, "w17.db.method") {
					continue // a storage rpc: generated, no Go
				}
				rpc := svc[m[2]:m[3]]
				feature := svcFeature
				if g := reRPCGate.FindStringSubmatch(body); g != nil {
					feature = g[1]
				}
				files := methods[handler][rpc]
				if missing, ok := stagedWithoutHandler(feature, files, gates, requires, conflicts); !ok {
					where := "no file declares it"
					if len(files) > 0 {
						var ds []string
						for _, f := range files {
							ds = append(ds, f+" ("+describe(gates[f])+")")
						}
						where = "declared in " + strings.Join(ds, ", ")
					}
					problems = append(problems, fmt.Sprintf("  %s.%s (%s) in %s\n      %s; not staged with: %s",
						svcName, rpc, stagedWith(feature), rel(dir, p), where, missing))
				}
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("a business rpc is staged without its handler:\n%s\n\n"+
		"  The generated server interface asks the handler for every staged rpc; an\n"+
		"  activation that stages the rpc and no file declaring its method fails to\n"+
		"  build (\"missing method\").\n\n"+
		"  fix: stage a file declaring the method in every activation the rpc is in —\n"+
		"  gate the rpc on the feature the handler's file needs, or give the other\n"+
		"  activations a file of their own that answers it",
		strings.Join(problems, "\n"))
}

// stagedWithoutHandler finds a valid activation that stages an rpc of feature
// ("" = always) and none of files; it describes it as the active features.
func stagedWithoutHandler(feature string, files []string, gates map[string]*stagedWhen, requires map[string][]string, conflicts map[[2]string]bool) (string, bool) {
	var named []string
	if feature != "" {
		named = append(named, feature)
	}
	for _, f := range files {
		named = append(named, gates[f].features()...)
	}
	vars := closure(requires, named)
	if len(vars) > 20 {
		return "(too many features to enumerate)", false
	}
	for bits := 0; bits < 1<<len(vars); bits++ {
		on := map[string]bool{}
		for i, v := range vars {
			on[v] = bits&(1<<i) != 0
		}
		if (feature != "" && !on[feature]) || !valid(on, requires, conflicts) {
			continue
		}
		handled := false
		for _, f := range files {
			if gates[f].staged(on) {
				handled = true
				break
			}
		}
		if !handled {
			var active, off []string
			for _, v := range vars {
				if on[v] {
					active = append(active, v)
				} else {
					off = append(off, v)
				}
			}
			return "[" + strings.Join(active, ", ") + "] on, [" + strings.Join(off, ", ") + "] off", false
		}
	}
	return "", true
}

// scanHandlerMethods maps each `*Handler` type to its methods and the files
// declaring them, and reports which of those types embed an
// Unimplemented…Server.
func scanHandlerMethods(root string) (map[string]map[string][]string, map[string]bool, error) {
	methods := map[string]map[string][]string{}
	embeds := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == root {
				return nil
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
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, perr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if perr != nil {
			return fmt.Errorf("%s: %w", path, perr)
		}
		for _, decl := range f.Decls {
			switch dd := decl.(type) {
			case *ast.FuncDecl:
				if dd.Recv == nil || len(dd.Recv.List) == 0 {
					continue
				}
				typ := receiverType(dd.Recv.List[0].Type)
				if !strings.HasSuffix(typ, "Handler") {
					continue
				}
				if methods[typ] == nil {
					methods[typ] = map[string][]string{}
				}
				methods[typ][dd.Name.Name] = append(methods[typ][dd.Name.Name], rel)
			case *ast.GenDecl:
				for _, spec := range dd.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || !strings.HasSuffix(ts.Name.Name, "Handler") {
						continue
					}
					if methods[ts.Name.Name] == nil {
						methods[ts.Name.Name] = map[string][]string{}
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					for _, fld := range st.Fields.List {
						if len(fld.Names) == 0 && strings.Contains(receiverType(fld.Type), "Unimplemented") {
							embeds[ts.Name.Name] = true
						}
					}
				}
			}
		}
		return nil
	})
	return methods, embeds, err
}

// receiverType is the type name of a receiver or an embedded field: T, *T,
// pkg.T or *pkg.T.
func receiverType(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return receiverType(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.Ident:
		return t.Name
	}
	return ""
}

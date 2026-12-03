package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storagePlugin writes a plugin whose storage service MQuery has rpc Get gated
// on rpcFeature, and Go files (path → source) under src/.
func storagePlugin(t *testing.T, rpcFeature string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(p, body string) {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gate := ""
	if rpcFeature != "" {
		gate = `option (w17.contrib.plugin_feature_rpc) = "` + rpcFeature + `";`
	}
	write("proto/queries/m.proto", "service MQuery {\n  rpc Get(Req) returns (Resp) {\n    option (w17.db.method) = { ops: { name: \"main\" } };\n    "+gate+"\n  }\n}\n")
	for p, body := range files {
		write("src/"+p, body)
	}
	return dir
}

const callsGet = "package handlers\n\nfunc (h *MHandler) Do() { h.Query.Get(nil, nil) }\n"

// The shape auth shipped in: an always-staged file calls a storage rpc gated
// on a default-on feature; switching it off leaves the client without Get.
func TestStorageCalls_AFileStagedWithoutTheRPCIsReported(t *testing.T) {
	dir := storagePlugin(t, "a", map[string]string{"handlers/x.go": callsGet})
	err := checkStorageCalls(dir, nil, reachChecker(nil, nil))
	if err == nil || !strings.Contains(err.Error(), "src/handlers/x.go:3 calls Query.Get (staged with a)") {
		t.Fatalf("err = %v, want the call in x.go reported", err)
	}
}

// Staged only where the rpc is: the rpc's feature, one requiring it, or an
// rpc every activation has. A call on another client (Mutation) or a method
// no storage rpc has is not this gate's.
func TestStorageCalls_ACallWhereTheRPCIsStagedPasses(t *testing.T) {
	for name, c := range map[string]struct {
		rpc      string
		files    map[string]string
		gates    map[string]*stagedWhen
		requires map[string][]string
	}{
		"same feature":      {"a", map[string]string{"handlers/a.go": callsGet}, map[string]*stagedWhen{"handlers/a.go": {anyOf: []string{"a"}}}, nil},
		"requiring feature": {"a", map[string]string{"handlers/b.go": callsGet}, map[string]*stagedWhen{"handlers/b.go": {anyOf: []string{"b"}}}, map[string][]string{"b": {"a"}}},
		"ungated rpc":       {"", map[string]string{"handlers/x.go": callsGet}, nil, nil},
		"another client":    {"a", map[string]string{"handlers/x.go": "package handlers\n\nfunc f(h *H) { h.Mutation.Get(nil) }\n"}, nil, nil},
		"not a storage rpc": {"a", map[string]string{"handlers/x.go": "package handlers\n\nfunc f(h *H) { h.Query.Other(nil) }\n"}, nil, nil},
	} {
		if err := checkStorageCalls(storagePlugin(t, c.rpc, c.files), c.gates, reachChecker(c.requires, nil)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

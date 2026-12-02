package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// handlerPlugin writes a plugin whose business service M has rpc Make gated on
// rpcFeature, and Go files (path → source) declaring its handler.
func handlerPlugin(t *testing.T, rpcFeature string, files map[string]string) string {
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
	write("proto/business/m.proto", "service M {\n  rpc Make(Req) returns (Resp) {\n    "+gate+"\n  }\n"+
		"  rpc Read(Req) returns (Resp) {\n    option (w17.db.method) = { ops: { name: \"main\" } };\n  }\n}\n")
	write("src/handlers/m.go", "package handlers\n\ntype MHandler struct{}\n")
	for p, body := range files {
		write("src/"+p, body)
	}
	return dir
}

const makeMethod = "package handlers\n\nfunc (h *MHandler) Make() {}\n"

// The shape auth's CreateServiceAccount shipped in: the rpc is gated on a,
// its handler staged only with a AND b — every activation of a alone lacks
// the method. A storage rpc (Read) has no Go and is not asked for.
func TestHandlers_AnRPCStagedWithoutItsHandlerIsReported(t *testing.T) {
	dir := handlerPlugin(t, "a", map[string]string{"handlers/ab.go": makeMethod})
	gates := map[string]*stagedWhen{"handlers/ab.go": {allOf: []string{"a", "b"}}}
	err := checkHandlers(dir, gates, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "M.Make") || !strings.Contains(err.Error(), "[a] on, [b] off") || strings.Contains(err.Error(), "M.Read") {
		t.Fatalf("err = %v, want M.Make reported for a without b, and nothing about Read", err)
	}
	// No file declares it at all.
	if err := checkHandlers(handlerPlugin(t, "", nil), nil, nil, nil); err == nil || !strings.Contains(err.Error(), "no file declares it") {
		t.Errorf("no handler: err = %v", err)
	}
}

// Staged in every activation the rpc is: the handler's feature, one the rpc's
// feature requires, a file of no feature, or two files covering the cases
// between them.
func TestHandlers_AHandlerInEveryActivationPasses(t *testing.T) {
	for name, c := range map[string]struct {
		rpc      string
		files    map[string]string
		gates    map[string]*stagedWhen
		requires map[string][]string
	}{
		"same feature":     {"a", map[string]string{"handlers/a.go": makeMethod}, map[string]*stagedWhen{"handlers/a.go": {anyOf: []string{"a"}}}, nil},
		"required feature": {"a", map[string]string{"handlers/b.go": makeMethod}, map[string]*stagedWhen{"handlers/b.go": {anyOf: []string{"b"}}}, map[string][]string{"a": {"b"}}},
		"always staged":    {"a", map[string]string{"handlers/x.go": makeMethod}, nil, nil},
		"two files": {"a", map[string]string{"handlers/ab.go": makeMethod, "handlers/a_only.go": makeMethod},
			map[string]*stagedWhen{"handlers/ab.go": {allOf: []string{"a", "b"}}, "handlers/a_only.go": {anyOf: []string{"a"}, unless: []string{"b"}}}, nil},
	} {
		if err := checkHandlers(handlerPlugin(t, c.rpc, c.files), c.gates, c.requires, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A handler embedding Unimplemented…Server answers a missing method itself.
func TestHandlers_AnUnimplementedEmbedIsNotChecked(t *testing.T) {
	dir := handlerPlugin(t, "a", nil)
	if err := os.WriteFile(filepath.Join(dir, "src/handlers/m.go"), []byte("package handlers\n\ntype MHandler struct{ pb.UnimplementedMServer }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkHandlers(dir, nil, nil, nil); err != nil {
		t.Errorf("err = %v, want none", err)
	}
}

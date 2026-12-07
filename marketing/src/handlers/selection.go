package handlers

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	w17pb "github.com/wandering-compiler/sdk/go/pb/w17"
)

// selection decides which recorded methods become events: a default by kind
// (`send`), then methods added (`include`) and removed (`exclude`, which wins
// over both).
type selection struct {
	mode    string
	include map[string]bool
	exclude map[string]bool
	reads   map[string]bool // every recorded method → whether it only reads
	// inner: `sources` is set, so records of methods the gateway does not
	// serve (storage, business) arrive too.
	inner bool
}

// newSelection reads the activation's send / include / exclude against the
// methods the stream records. A method name it does not record is refused:
// the lists are typed by hand, and a typo would send nothing, silently.
//
// With inner (the activation's `sources` is set) the lists may also name
// methods the gateway does not serve, as long as they are method names.
func newSelection(mode, include, exclude string, reads map[string]bool, inner bool) (selection, error) {
	s := selection{mode: strings.ToLower(strings.TrimSpace(mode)), reads: reads, inner: inner}
	if s.mode == "" {
		s.mode = "mutations"
	}
	switch s.mode {
	case "mutations", "queries", "all", "off":
	default:
		return selection{}, fmt.Errorf("marketing plugin: send %q: want mutations, queries, all or off", mode)
	}
	var err error
	if s.include, err = methodList("include", include, reads, inner); err != nil {
		return selection{}, err
	}
	if s.exclude, err = methodList("exclude", exclude, reads, inner); err != nil {
		return selection{}, err
	}
	return s, nil
}

func methodList(name, list string, reads map[string]bool, inner bool) (map[string]bool, error) {
	out := map[string]bool{}
	var unknown []string
	for _, m := range strings.Split(list, ",") {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		if _, ok := reads[m]; !ok && !(inner && methodName.MatchString(m)) {
			unknown = append(unknown, m)
			continue
		}
		out[m] = true
	}
	if len(unknown) > 0 {
		known := make([]string, 0, len(reads))
		for m := range reads {
			known = append(known, m)
		}
		sort.Strings(known)
		return nil, fmt.Errorf("marketing plugin: %s names %s, which the request stream does not record\n"+
			"  fix: name methods as a record does (/<package>.<Service>/<Method>); recorded: %s",
			name, strings.Join(unknown, ", "), strings.Join(known, ", "))
	}
	return out, nil
}

// sends reports whether a record of method becomes an event.
func (s selection) sends(method string) bool {
	if s.exclude[method] {
		return false
	}
	if s.include[method] {
		return true
	}
	switch s.mode {
	case "all":
		return true
	case "mutations":
		return !s.isRead(method)
	case "queries":
		return s.isRead(method)
	}
	return false
}

// isRead reports whether method only reads: as the gateway serves it, or,
// for a method it does not serve (a storage or business call `sources`
// chose), whether its service is a Query service.
func (s selection) isRead(method string) bool {
	if r, ok := s.reads[method]; ok {
		return r
	}
	svc := strings.TrimPrefix(method, "/")
	if i := strings.IndexByte(svc, '/'); i >= 0 {
		svc = svc[:i]
	}
	return strings.HasSuffix(svc, "Query")
}

// gatewayRecords are the records of the methods the gateway serves: the
// ones brevo_attributes has attributes for.
func (s selection) gatewayRecords(records []*w17pb.RequestEventMeta) []*w17pb.RequestEventMeta {
	if !s.inner {
		return records
	}
	out := records[:0:0]
	for _, r := range records {
		if _, ok := s.reads[r.GetMethod()]; ok {
			out = append(out, r)
		}
	}
	return out
}

// methodName is a gRPC full method name: /<package>.<Service>/<Method>.
var methodName = regexp.MustCompile(`^/[A-Za-z_][A-Za-z0-9_.]*\.[A-Za-z_][A-Za-z0-9_]*/[A-Za-z_][A-Za-z0-9_]*$`)

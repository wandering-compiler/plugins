package handlers

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/wandering-compiler/sdk/go/lib/eventlog"
	"github.com/wandering-compiler/sdk/go/lib/sysevents/exporter"
	"github.com/wandering-compiler/sdk/go/lib/sysevents/subscriber"
	w17pb "github.com/wandering-compiler/sdk/go/pb/w17"
	syseventspb "github.com/wandering-compiler/sdk/go/pb/w17/sysevents"

	pb "github.com/wandering-compiler/plugins/marketing/gen/pb"
)

// ConsumeMarketing is the plugin's consumer as it was before it became an
// exporter (eventlog.MarketingConsumer): the batch's metas, handed to the
// same logic. The tests written against the request stream's batches call
// it, and TestExporter_SameBrevoCallsAsTheRequestConsumer runs it through
// the eventlog adapter as the oracle the exporter is held to.
func (t *brevoTool) ConsumeMarketing(ctx context.Context, batch *eventlog.ConsumedBatch) error {
	metas := make([]*w17pb.RequestEventMeta, 0, len(batch.Records))
	for _, rec := range batch.Records {
		metas = append(metas, rec.Meta)
	}
	return t.consumeRecords(ctx, metas)
}

// The auth response's field numbers the fixture's x-w17-user carries.
var testAuth = exporter.AuthFields{Scopes: 5, MarketingConsent: 9, MembershipKind: 7}

func stamp(user, kind string, consent bool, org string) string {
	var b []byte
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	b = protowire.AppendString(b, user)
	b = protowire.AppendTag(b, 7, protowire.BytesType)
	b = protowire.AppendString(b, kind)
	b = protowire.AppendTag(b, 9, protowire.VarintType)
	b = protowire.AppendVarint(b, protowire.EncodeBool(consent))
	var entry []byte
	entry = protowire.AppendTag(entry, 1, protowire.BytesType)
	entry = protowire.AppendString(entry, "org_id")
	entry = protowire.AppendTag(entry, 2, protowire.BytesType)
	entry = protowire.AppendString(entry, org)
	b = protowire.AppendTag(b, 5, protowire.BytesType)
	b = protowire.AppendBytes(b, entry)
	return base64.StdEncoding.EncodeToString(b)
}

const insertTask = "/e2e.app.tasks.TasksStorageMutation/InsertTask"

// sysBatch is one recorded batch: the gateway's marketing calls of signed-in
// users (REST and MCP), an anonymous one, an audit-only one, an inner
// storage call a REST call made, and a call of a user the plugin erased.
func sysBatch() *subscriber.Batch {
	mkt := []syseventspb.Purpose{syseventspb.Purpose_PURPOSE_MARKETING}
	aud := []syseventspb.Purpose{syseventspb.Purpose_PURPOSE_AUDIT}
	n := 0
	call := func(origin, method, user string, purposes []syseventspb.Purpose, chain ...string) *subscriber.Event {
		n++
		raw := &syseventspb.SystemEvent{
			Origin: origin, Chain: chain, Kind: syseventspb.Kind_KIND_UNARY,
			TraceId:       []byte(fmt.Sprintf("trace-%010d", n)),
			SpanId:        []byte(fmt.Sprintf("span%04d", n)),
			StartUnixNano: monday.UnixNano() + int64(n)*1_000_000_000, DurationNanos: int64(n) * 1_500_000,
		}
		if user != "" {
			raw.Metadata = map[string]string{"x-w17-user": stamp(user, "member", n%2 == 0, "org-"+user)}
		}
		if chain == nil {
			raw.Edge = &syseventspb.Edge{
				Route: "/api/v1/tasks", HttpStatus: 201, Purposes: purposes, RequestId: fmt.Sprintf("req-%d", n),
				Client: &syseventspb.Client{Ip: "10.0.0.1", UserAgent: "ua", Referrer: "https://ref.example/page?q=1", Utm: map[string]string{"utm_source": "news", "utm_campaign": "dec"}},
			}
		}
		return subscriber.NewEvent(raw, method, nil, nil)
	}
	return &subscriber.Batch{Service: "gw", Instance: "gw-1", Events: []*subscriber.Event{
		call("rest", createTask, "u1", mkt),
		call("mcp", getTask, "u2", mkt),
		call("rest", createTask, "", mkt),   // anonymous: no marketing record
		call("rest", createTask, "u1", aud), // audit only
		call("storage", insertTask, "u1", nil, "rest"),
		call("rest", createTask, "u3", mkt), // erased below
		call("rest", createTask, "u2", mkt),
		call("rest", getTask, "u1", mkt),
	}}
}

// outcome is everything the tool did, as text.
func outcome(f *fakeBrevo, l *ledger) string {
	var sent []string
	for id := range l.sent {
		sent = append(sent, id)
	}
	sort.Strings(sent)
	var activity []string
	for u, attrs := range l.activity {
		for a, at := range attrs {
			activity = append(activity, u+"/"+a+"="+at.String())
		}
	}
	sort.Strings(activity)
	return fmt.Sprintf("events=%+v\nupserts=%v\nupdates=%v\ndeletes=%v\nsent=%v\nactivity=%v", f.batches, f.upserts, f.updates, f.deletes, sent, activity)
}

// The exporter sends exactly what the request consumer sent for the same
// recorded batch: the same events (names, contacts, properties, dates), the
// same attribute writes, the same SentEvent and Activity rows — with events,
// attributes or both, a selection, an erased user, and with and without
// sources.
func TestExporter_SameBrevoCallsAsTheRequestConsumer(t *testing.T) {
	cases := []struct {
		name, send, include, exclude, sources string
		events, attributes                    bool
	}{
		{name: "events", send: "all", events: true},
		{name: "mutations only", send: "mutations", events: true},
		{name: "attributes", send: "all", attributes: true},
		{name: "both, excluding a method", send: "all", exclude: getTask, events: true, attributes: true},
		{name: "off, including one", send: "off", include: getTask, events: true},
		{name: "sources rest+storage", send: "all", sources: "rest+storage", events: true},
		{name: "sources mcp", send: "all", sources: "mcp", events: true, attributes: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			run := func(through func(ctx context.Context, tl *brevoTool, b *subscriber.Batch) error) string {
				f, l := &fakeBrevo{known: map[string]bool{"u1": true}}, &ledger{sent: map[string]bool{}}
				sel, err := newSelection(c.send, c.include, c.exclude, map[string]bool{createTask: false, getTask: true}, c.sources != "")
				if err != nil {
					t.Fatal(err)
				}
				tl := &brevoTool{client: f, sel: sel, sources: c.sources, consentAttr: "W17_MARKETING_CONSENT", events: c.events, attributes: c.attributes, query: l, mutation: l}
				ctx := context.Background()
				if err := tl.onUserCreated(ctx, &pb.AuthUserCreated{UserId: "u3", Email: "u3@x.example"}); err != nil {
					t.Fatal(err)
				}
				if err := tl.onUserDeleted(ctx, &pb.AuthUserDeleted{UserId: "u3"}); err != nil {
					t.Fatal(err)
				}
				f.upserts, f.deletes = nil, nil // the fixture's own writes
				if err := through(ctx, tl, sysBatch()); err != nil {
					t.Fatal(err)
				}
				return outcome(f, l)
			}
			before := run(func(ctx context.Context, tl *brevoTool, b *subscriber.Batch) error {
				src, err := subscriber.ParseSources(c.sources)
				if err != nil {
					return err
				}
				// The deprecated adapter on purpose: it is the oracle.
				consumer, err := eventlog.MarketingSystemEvents(tl, eventlog.SystemEventsOptions{ //nolint:staticcheck // SA1019: the request consumer's path is what the exporter is compared with
					Domain: "app", Sources: src,
					Auth: eventlog.AuthFields{Scopes: protowire.Number(testAuth.Scopes), MarketingConsent: protowire.Number(testAuth.MarketingConsent), MembershipKind: protowire.Number(testAuth.MembershipKind)},
				})
				if err != nil {
					return err
				}
				return consumer.Consume(ctx, b)
			})
			after := run(func(ctx context.Context, tl *brevoTool, b *subscriber.Batch) error {
				var s exporter.Set
				if err := s.Add("marketing-brevo", tl); err != nil {
					return err
				}
				st, err := s.Start(ctx, exporter.Host{Domain: "app", Auth: testAuth})
				if err != nil {
					return err
				}
				return st.Consumers[0].Consumer.Consume(ctx, b)
			})
			if before != after {
				t.Errorf("the exporter differs from the request consumer:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			if !strings.Contains(after, "u1") && (c.events || c.attributes) && c.sources != "mcp" {
				t.Errorf("nothing of u1 reached Brevo — the comparison compared nothing:\n%s", after)
			}
			if strings.Contains(after, "u3") {
				t.Errorf("the erased user reached Brevo:\n%s", after)
			}
		})
	}
}

// The declaration: the marketing calls with the caller's metadata, no bodies,
// slow (a record is never dropped), narrowed by sources.
func TestExporter_Declaration(t *testing.T) {
	d := (&brevoTool{sources: "rest,mcp"}).Declare()
	if d.Pressure != exporter.Slow || !d.Metadata || d.Bodies || d.Sources != "rest,mcp" ||
		len(d.Purposes) != 1 || d.Purposes[0] != exporter.PurposeMarketing {
		t.Errorf("declaration %+v", d)
	}
	var s exporter.Set
	if err := s.Add("marketing-brevo", &brevoTool{}); err != nil {
		t.Fatal(err)
	}
	st, err := s.Start(context.Background(), exporter.Host{Domain: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.Consumers[0]; r.Omits != subscriber.Bodies || r.Strategy != subscriber.Slow {
		t.Errorf("registered %+v", r)
	}
	if err := (&brevoTool{sources: "+"}).Start(context.Background(), exporter.Host{Domain: "app"}); err == nil {
		t.Error("sources that do not parse started")
	}
}

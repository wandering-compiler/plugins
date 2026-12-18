package handlers

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wandering-compiler/sdk/go/lib/eventlog"
	w17pb "github.com/wandering-compiler/sdk/go/pb/w17"

	pb "github.com/wandering-compiler/plugins/marketing/gen/pb"
	"github.com/wandering-compiler/plugins/marketing/lib/brevo"
)

// ConsumeMarketing is the deprecated request consumer
// (eventlog.MarketingConsumer), the path without system_events — on a
// project generated before w17 0.3 the only one: the batch's records, handed
// to consumeRecords.
func (t *brevoTool) ConsumeMarketing(ctx context.Context, batch *eventlog.ConsumedBatch) error {
	metas := make([]*w17pb.RequestEventMeta, 0, len(batch.Records))
	for _, rec := range batch.Records {
		metas = append(metas, rec.Meta)
	}
	return t.consumeRecords(ctx, metas)
}

// consumeRecords sends one subject's marketing records of a batch to Brevo
// (Export hands it each group of the request view, in order): as date
// attributes on the contact (brevo_attributes), as events (brevo_events), or
// both.
//
// Events: the stream delivers a batch at least once, and Brevo has no idempotency key,
// so a record already sent is skipped (SentEvent), and a record is recorded
// as sent only once Brevo accepted it. A transient failure returns an error
// and the stream redelivers the batch; what was sent before it is skipped
// then. An event Brevo refuses for its content is logged and not retried:
// sending it again would be refused again.
//
// A record of a user the plugin holds erased writes nothing (brevo/erasure):
// an event alone would create the contact again, keyed by the user's id. The
// records arrive late (a backlog, a redelivery, a dead-letter replay) while
// UserDeleted is handled at once, so the rows are read once per batch, and
// again after the batch is written, for an erasure that landed meanwhile.
func (t *brevoTool) consumeRecords(ctx context.Context, records []*w17pb.RequestEventMeta) error {
	var candidates []*w17pb.RequestEventMeta
	seen := map[string]bool{}
	var users []string
	for _, meta := range records {
		if meta != nil && meta.GetUserId() != "" && t.sel.sends(meta.GetMethod()) {
			candidates = append(candidates, meta)
			if u := meta.GetUserId(); !seen[u] {
				seen[u] = true
				users = append(users, u)
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Strings(users)
	erased, err := t.erasedOf(ctx, users)
	if err != nil {
		return err
	}
	var selected []*w17pb.RequestEventMeta
	for _, meta := range candidates {
		if !erased[meta.GetUserId()] {
			selected = append(selected, meta)
		}
	}
	if len(selected) == 0 {
		return nil
	}
	// The attributes first: writing them again is harmless (an attribute
	// only moves forward), so a failure here redelivers the batch with no
	// event sent yet, and an event failure after it redoes them for nothing.
	if t.attributes {
		if err := writeActivity(t, ctx, t.sel.gatewayRecords(selected)); err != nil {
			return err
		}
	}
	if t.events {
		if err := t.sendEvents(ctx, selected); err != nil {
			return err
		}
	}
	var written []string
	for _, u := range users {
		if !erased[u] {
			written = append(written, u)
		}
	}
	return t.undoForErased(ctx, written...)
}

// sendEvents sends the selected records as Brevo events (brevo_events).
func (t *brevoTool) sendEvents(ctx context.Context, selected []*w17pb.RequestEventMeta) error {
	type pending struct {
		id    string
		event brevo.Event
	}
	var todo []pending
	var ids []string
	for _, meta := range selected {
		ev, ok := eventFor(meta)
		if !ok {
			continue
		}
		id := hex.EncodeToString(meta.GetId())
		todo = append(todo, pending{id: id, event: ev})
		ids = append(ids, id)
	}
	if len(todo) == 0 {
		return nil
	}
	sent, err := t.query.ListSentEvents(ctx, &pb.ListSentEventsReq{Ids: ids})
	if err != nil {
		return fmt.Errorf("marketing plugin: which records were sent: %w", err)
	}
	done := map[string]bool{}
	for _, id := range sent.GetIds() {
		done[id] = true
	}
	var chunk []pending
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		events := make([]brevo.Event, len(chunk))
		for i, p := range chunk {
			events[i] = p.event
		}
		res, err := t.client.SendEvents(ctx, events)
		if err != nil {
			return fmt.Errorf("marketing plugin: sending %d events to Brevo: %w", len(events), err)
		}
		// Refused or accepted, none is to be sent again. Every one is
		// recorded, whatever happens to another: stopping at the first
		// failed record left the rest of the chunk — accepted by Brevo —
		// to be sent again by the redelivery. A failed one is tried again at
		// once; one that still fails is the only one the redelivery resends.
		var failed error
		for i, p := range chunk {
			if reason, refused := res.Failed[i]; refused {
				log.Printf("marketing plugin: Brevo refused event %s (record %s): %s", p.event.EventName, p.id, reason)
			}
			var err error
			for attempt := 0; attempt < recordSentAttempts; attempt++ {
				if err = t.recordSent(ctx, p.id); err == nil {
					break
				}
			}
			if err != nil && failed == nil {
				failed = err
			}
		}
		chunk = chunk[:0]
		return failed
	}
	size := 0
	for _, p := range todo {
		if done[p.id] {
			continue
		}
		n := approxSize(p.event)
		if len(chunk) == brevo.MaxBatchEvents || (len(chunk) > 0 && size+n > brevo.MaxBatchBytes*9/10) {
			if err := flush(); err != nil {
				return err
			}
			size = 0
		}
		chunk = append(chunk, p)
		size += n
	}
	return flush()
}

// recordSentAttempts is how often recording one sent record is tried before
// it is left for the redelivery (which then sends it again).
const recordSentAttempts = 3

// recordSent remembers a record as sent; one a concurrent replica recorded
// first is the same outcome.
func (t *brevoTool) recordSent(ctx context.Context, id string) error {
	_, err := t.mutation.RecordSentEvent(ctx, &pb.RecordSentEventReq{Id: id})
	if err != nil && !isUniqueViolation(err) {
		return fmt.Errorf("marketing plugin: recording record %s as sent: %w", id, err)
	}
	return nil
}

var eventNameRe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// eventName is the Brevo event a method's record becomes: `<Service>_<Method>`
// (`/e2e.app.tasks.TasksBusiness/CreateTask` → `TasksBusiness_CreateTask`),
// in the characters Brevo accepts.
func eventName(method string) string {
	svc, name, _ := strings.Cut(strings.TrimPrefix(method, "/"), "/")
	if i := strings.LastIndex(svc, "."); i >= 0 {
		svc = svc[i+1:]
	}
	n := eventNameRe.ReplaceAllString(svc+"_"+name, "_")
	if len(n) > 255 {
		n = n[:255]
	}
	return n
}

// eventFor is the Brevo event a record becomes, keyed by the user's id;
// false for a record of nobody (marketing records are signed-in only, so
// this is defensive).
func eventFor(meta *w17pb.RequestEventMeta) (brevo.Event, bool) {
	user := meta.GetUserId()
	if user == "" {
		return brevo.Event{}, false
	}
	props := map[string]any{
		"w17_api":         strings.ToLower(strings.TrimPrefix(meta.GetApi().String(), "REQUEST_API_")),
		"w17_duration_ms": meta.GetDurationMicros() / 1000,
	}
	if s := meta.GetHttpStatus(); s != 0 {
		props["w17_status"] = s
	} else {
		props["w17_grpc_code"] = meta.GetGrpcCode()
	}
	if r := meta.GetRoute(); r != "" {
		props["w17_route"] = r
	}
	// The organization the request acted in and the caller's kind of
	// membership there (the account type) are the request's, not the
	// person's: one user may work in two organizations at once, as staff of
	// one and a client of the other. On the event, never on the contact,
	// where the last request would overwrite the one before. Absent when the
	// project has no organizations or no kinds.
	if org := meta.GetOrgId(); org != "" {
		props["w17_org_id"] = org
	}
	if kind := meta.GetMembershipKind(); kind != "" {
		props["w17_account_type"] = kind
	}
	if meta.GetTruncated() {
		props["w17_truncated"] = true
	}
	if c := meta.GetClient(); c != nil {
		for k, v := range c.GetUtm() {
			props["utm_"+cut(eventNameRe.ReplaceAllString(k, "_"), maxUTMValue)] = cut(v, maxUTMValue)
		}
		if r := referrerOf(c.GetReferrer()); r != "" {
			props["referrer"] = r
		}
	}
	// Nothing goes to the contact (ContactProperties): the consent attribute
	// comes only from the Contact row, dated, by the consent handler. The
	// record's consent is the request's snapshot (its authentication, cached
	// for minutes), and a record delivered after the user's decision — a
	// backlog, a redelivery, a replay — would move the attribute back.
	ev := brevo.Event{
		EventName:       eventName(meta.GetMethod()),
		Identifiers:     brevo.Identifiers{ExtID: user},
		EventProperties: props,
	}
	if st := meta.GetStart(); st != nil {
		ev.EventDate = st.AsTime().UTC().Format(time.RFC3339Nano)
	}
	return ev, true
}

// maxUTMValue bounds a UTM parameter's name and value on the event: a
// campaign label, not a place for whatever a link carries.
const maxUTMValue = 200

// maxReferrer bounds the referrer on the event.
const maxReferrer = 500

// referrerOf is the referrer as the event carries it: its scheme, host and
// path, without user info, query string or fragment — those can carry an
// address, a token, a document's name, which a personalised link would ship
// into the marketing tool with every request. "" for one that is no
// absolute URL.
func referrerOf(r string) string {
	u, err := url.Parse(r)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return cut((&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String(), maxReferrer)
}

// cut is s cut to at most n runes.
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// approxSize estimates an event's share of a batch body.
func approxSize(ev brevo.Event) int {
	n := 128 + len(ev.EventName) + len(ev.Identifiers.ExtID)
	for k, v := range ev.EventProperties {
		n += len(k) + len(fmt.Sprint(v)) + 8
	}
	for k, v := range ev.ContactProperties {
		n += len(k) + len(fmt.Sprint(v)) + 8
	}
	return n
}

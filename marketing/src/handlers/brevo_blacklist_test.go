package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/wandering-compiler/sdk/go/core/grpcerr"
	"github.com/wandering-compiler/sdk/go/lib/reqmeta/authority"

	pb "github.com/wandering-compiler/plugins/marketing/gen/pb"
	"github.com/wandering-compiler/plugins/marketing/lib/brevo"
)

var (
	day1 = time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
	day2 = day1.Add(24 * time.Hour)
	day3 = day2.Add(24 * time.Hour)
)

func consentEvent(user string, consent bool, at time.Time) *pb.AuthMarketingConsentChanged {
	return &pb.AuthMarketingConsentChanged{UserId: user, Consent: consent, DecidedAt: timestamppb.New(at)}
}

func last(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

// brevo/blacklisted-without-consent: a new account's contact is created
// blacklisted — its consent is unknown, which is no consent — and without a
// consent attribute, since an unknown consent is not a false one.
func TestContacts_ANewAccountIsBlacklisted(t *testing.T) {
	f, l := &fakeBrevo{}, &ledger{}
	if err := tool(t, f, l, "all", "", "").onUserCreated(context.Background(), &pb.AuthUserCreated{UserId: "u1", Email: "A@X.example"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.upserts, ";") != "u1|A@X.example|map[]|bl=true" {
		t.Errorf("upserts = %v, want the contact created blacklisted, no consent attribute", f.upserts)
	}
	if l.contacts["u1"].GetEmail() != "a@x.example" {
		t.Errorf("kept address = %q, want it lower-cased", l.contacts["u1"].GetEmail())
	}
}

// brevo/blacklisted-without-consent: the consent sets the attribute and
// emailBlacklisted = !consent, together, in one write.
func TestConsent_SetsEmailBlacklistedWithTheAttribute(t *testing.T) {
	f, l := &fakeBrevo{known: map[string]bool{"u1": true}}, &ledger{}
	tl := tool(t, f, l, "all", "", "")
	ctx := context.Background()
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day1)); err != nil {
		t.Fatal(err)
	}
	if got := last(f.updates); got != "u1|map[W17_MARKETING_CONSENT:true W17_MARKETING_CONSENT_AT:2026-10-01]|bl=false" {
		t.Errorf("consent given: %s", got)
	}
	if err := tl.onConsentChanged(ctx, consentEvent("u1", false, day2)); err != nil {
		t.Fatal(err)
	}
	if got := last(f.updates); got != "u1|map[W17_MARKETING_CONSENT:false W17_MARKETING_CONSENT_AT:2026-10-02]|bl=true" {
		t.Errorf("consent withdrawn: %s", got)
	}
}

// brevo/address-change-keeps-subscription: an address change never
// subscribes. Without a consent (or after an unsubscribe in Brevo the consent
// predates) it writes the contact blacklisted; with one it leaves
// emailBlacklisted out, so whatever Brevo holds — an unsubscribe made there
// included — stands.
func TestContacts_AnAddressChangeNeverSubscribes(t *testing.T) {
	for _, c := range []struct {
		name  string
		state *pb.ContactRow
		want  string
	}{
		{"no state (an account from before the plugin kept any)", nil, "bl=true"},
		{"consent unknown", &pb.ContactRow{UserId: "u1", Email: "a@x.example"}, "bl=true"},
		{"consent refused", &pb.ContactRow{UserId: "u1", Consent: false, ConsentAt: timestamppb.New(day1)}, "bl=true"},
		{"consent given", &pb.ContactRow{UserId: "u1", Consent: true, ConsentAt: timestamppb.New(day1)}, "bl=unset"},
		{"unsubscribed in Brevo after consenting", &pb.ContactRow{UserId: "u1", Consent: true, ConsentAt: timestamppb.New(day1), UnsubscribedAt: timestamppb.New(day2)}, "bl=true"},
		{"consented again after unsubscribing", &pb.ContactRow{UserId: "u1", Consent: true, ConsentAt: timestamppb.New(day3), UnsubscribedAt: timestamppb.New(day2)}, "bl=unset"},
	} {
		f, l := &fakeBrevo{known: map[string]bool{"u1": true}}, &ledger{}
		if c.state != nil {
			l.contacts = map[string]*pb.ContactRow{"u1": c.state}
		}
		if err := tool(t, f, l, "all", "", "").onUserUpdated(context.Background(), &pb.AuthUserUpdated{UserId: "u1", Email: "new@x.example"}); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if want := "u1|map[EMAIL:new@x.example]|" + c.want; last(f.updates) != want {
			t.Errorf("%s: %s, want %s", c.name, last(f.updates), want)
		}
		if l.contacts["u1"].GetEmail() != "new@x.example" {
			t.Errorf("%s: the new address was not kept", c.name)
		}
	}
}

// brevo/address-change-keeps-subscription: a decision older than the one on
// record (a redelivery overtaken by a newer event) leaves the newer standing.
func TestConsent_AnOlderDecisionDoesNotOverwriteANewerOne(t *testing.T) {
	f := &fakeBrevo{known: map[string]bool{"u1": true}}
	l := &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", Consent: false, ConsentAt: timestamppb.New(day2)}}}
	if err := tool(t, f, l, "all", "", "").onConsentChanged(context.Background(), consentEvent("u1", true, day1)); err != nil {
		t.Fatal(err)
	}
	if c := l.contacts["u1"]; c.GetConsent() || !c.GetConsentAt().AsTime().Equal(day2) {
		t.Errorf("state = %+v, want the newer withdrawal kept", c)
	}
	if got := last(f.updates); got != "u1|map[W17_MARKETING_CONSENT:false W17_MARKETING_CONSENT_AT:2026-10-02]|bl=true" {
		t.Errorf("Brevo got %s, want the newer withdrawal", got)
	}
}

// brevo/erasure: the plugin's row loses the address on UserDeleted, and a
// late event of the erased user writes nothing to Brevo.
func TestContacts_AnErasedUserIsNotWrittenAgain(t *testing.T) {
	f, l := &fakeBrevo{known: map[string]bool{"u1": true}}, &ledger{}
	tl := tool(t, f, l, "all", "", "")
	ctx := context.Background()
	_ = tl.onUserCreated(ctx, &pb.AuthUserCreated{UserId: "u1", Email: "a@x.example"})
	if err := tl.onUserDeleted(ctx, &pb.AuthUserDeleted{UserId: "u1"}); err != nil {
		t.Fatal(err)
	}
	if c := l.contacts["u1"]; c.GetEmail() != "" || c.GetErasedAt() == nil {
		t.Errorf("state after erasure = %+v, want no address and erased_at", c)
	}
	n := len(f.updates) + len(f.upserts)
	_ = tl.onUserUpdated(ctx, &pb.AuthUserUpdated{UserId: "u1", Email: "b@x.example"})
	_ = tl.onConsentChanged(ctx, consentEvent("u1", true, day3))
	if len(f.updates)+len(f.upserts) != n {
		t.Errorf("an erased user's late events reached Brevo: %v %v", f.upserts, f.updates)
	}
}

// A failure of the plugin's own table is retried (an error to the stream),
// and Brevo is not written without it: the blacklist status would be a guess.
func TestContacts_AStateFailureIsRetried(t *testing.T) {
	f, l := &fakeBrevo{}, &ledger{writeErr: errors.New("db down")}
	tl := tool(t, f, l, "all", "", "")
	if err := tl.onUserCreated(context.Background(), &pb.AuthUserCreated{UserId: "u1", Email: "a@x.example"}); err == nil {
		t.Error("a failed state write was swallowed")
	}
	if err := tl.onConsentChanged(context.Background(), consentEvent("u1", true, day1)); err == nil {
		t.Error("a failed consent write was swallowed")
	}
	if len(f.upserts)+len(f.updates) != 0 {
		t.Errorf("Brevo was written without the state: %v %v", f.upserts, f.updates)
	}
}

// ── brevo_webhook ───────────────────────────────────────────────────────

type hookCalls struct {
	got []string
	err error
}

func (h *hookCalls) fn(_ context.Context, req *pb.ConsentWithdrawnReq) (*pb.ConsentWithdrawnResp, error) {
	h.got = append(h.got, req.GetUserId()+"@"+req.GetWithdrawnAt().AsTime().Format(time.RFC3339))
	return &pb.ConsentWithdrawnResp{}, h.err
}

func webhook(t *testing.T, l *ledger, token string, h *hookCalls) *brevoWebhook {
	t.Helper()
	w := &brevoWebhook{token: token, tool: tool(t, &fakeBrevo{}, l, "all", "", "")}
	if h != nil {
		w.hooks = append(w.hooks, h.fn)
	}
	return w
}

func withToken(token string) context.Context {
	return authority.FromWire(context.Background(), metadata.Pairs(brevoWebhookTokenKey, token))
}

const unsubscribe = `{"id":1,"camp_id":7,"email":"A@X.example","event":"unsubscribe","date_event":"2026-10-02 09:00:00","ts_event":1791018000}`

// brevo_webhook/authenticated: a call without the token, with another, or
// while none is configured is refused, and nothing is recorded.
func TestIngestBrevo_RefusesWithoutTheToken(t *testing.T) {
	for _, c := range []struct {
		name, configured string
		ctx              context.Context
	}{
		{"no token", "s3cret", context.Background()},
		{"wrong token", "s3cret", withToken("guess")},
		{"empty token", "s3cret", withToken("")},
		{"none configured", "", withToken("")},
		{"none configured, any token", "", withToken("anything")},
	} {
		l := &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", Email: "a@x.example"}}}
		h := &hookCalls{}
		_, err := webhook(t, l, c.configured, h).IngestBrevo(c.ctx, &pb.IngestBrevoReq{RawPayload: []byte(unsubscribe)})
		if status.Code(err) != codes.Unauthenticated {
			t.Errorf("%s: %v, want Unauthenticated", c.name, err)
		}
		if len(h.got) != 0 || l.contacts["u1"].GetUnsubscribedAt() != nil {
			t.Errorf("%s: an unauthenticated call recorded something", c.name)
		}
	}
}

// brevo_webhook/unsubscribe-writes-back: an unsubscribe is kept on the
// contact and handed to the project's hook for the user of that address,
// at the time Brevo says it happened.
func TestIngestBrevo_AnUnsubscribeIsWrittenBack(t *testing.T) {
	l := &ledger{contacts: map[string]*pb.ContactRow{
		"u1": {UserId: "u1", Email: "a@x.example", Consent: true, ConsentAt: timestamppb.New(day1)},
		"u2": {UserId: "u2", Email: "b@x.example"},
	}}
	h := &hookCalls{}
	resp, err := webhook(t, l, "s3cret", h).IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(unsubscribe)})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1791018000, 0).UTC()
	if resp.GetUnsubscribed() != 1 || strings.Join(h.got, ";") != "u1@"+at.Format(time.RFC3339) {
		t.Errorf("unsubscribed %d, hook calls %v", resp.GetUnsubscribed(), h.got)
	}
	if got := l.contacts["u1"].GetUnsubscribedAt(); got == nil || !got.AsTime().Equal(at) {
		t.Errorf("unsubscribed_at = %v", got)
	}
	if !stateOf(l.contacts["u1"]).blacklisted() {
		t.Error("an unsubscribed contact would be subscribed by its next write")
	}
	if l.contacts["u2"].GetUnsubscribedAt() != nil {
		t.Error("another address was unsubscribed")
	}
}

// A batched delivery, other events, an address nobody has: only the
// unsubscribes of known users are written back; the rest is acknowledged.
func TestIngestBrevo_ABatchAndWhatItIgnores(t *testing.T) {
	l := &ledger{contacts: map[string]*pb.ContactRow{
		"u1": {UserId: "u1", Email: "a@x.example"},
		"u3": {UserId: "u3", ErasedAt: timestamppb.New(day1), Email: "c@x.example"},
	}}
	h := &hookCalls{}
	body := `[` + unsubscribe + `,{"event":"opened","email":"a@x.example"},{"event":"unsubscribe","email":"nobody@x.example"},{"event":"unsubscribe","email":"c@x.example"}]`
	resp, err := webhook(t, l, "s3cret", h).IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetUnsubscribed() != 1 || len(h.got) != 1 || !strings.HasPrefix(h.got[0], "u1@") {
		t.Errorf("unsubscribed %d, hook calls %v, want u1 alone", resp.GetUnsubscribed(), h.got)
	}
	l.badEmail = "c@x.example"
	if _, err := webhook(t, l, "s3cret", h).IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(`{"event":"unsubscribe","email":"c@x.example"}`)}); err != nil {
		t.Errorf("an address the table refuses = %v, want it acknowledged (redelivering it fails the same way)", err)
	}
	if _, err := webhook(t, l, "s3cret", h).IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte("{not json")}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("a malformed body = %v, want InvalidArgument", err)
	}
}

// A hook that fails fails the delivery (Unavailable, which Brevo sends
// again); the unsubscribe is kept on the contact meanwhile, and the
// redelivery writes back the same again.
func TestIngestBrevo_AFailedWriteBackIsRedelivered(t *testing.T) {
	l := &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", Email: "a@x.example"}}}
	h := &hookCalls{err: errors.New("business tier unreachable")}
	w := webhook(t, l, "s3cret", h)
	if _, err := w.IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(unsubscribe)}); status.Code(err) != codes.Unavailable {
		t.Fatalf("a failed hook = %v, want Unavailable", err)
	}
	if l.contacts["u1"].GetUnsubscribedAt() == nil {
		t.Error("the unsubscribe was not kept while the write-back failed")
	}
	h.err = nil
	if _, err := w.IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(unsubscribe)}); err != nil {
		t.Fatal(err)
	}
	if len(h.got) != 2 {
		t.Errorf("hook calls %v, want the redelivery written back", h.got)
	}
}

// ── the one-time reconciliation ─────────────────────────────────────────

const (
	uA = "0199a000-0000-7000-8000-00000000000a"
	uB = "0199a000-0000-7000-8000-00000000000b"
	uC = "0199a000-0000-7000-8000-00000000000c"
	uD = "0199a000-0000-7000-8000-00000000000d"
	uE = "0199a000-0000-7000-8000-00000000000e"
)

func reconcileFixture() (*fakeBrevo, *ledger) {
	f := &fakeBrevo{known: map[string]bool{uA: true, uB: true, uC: true, uD: true, uE: true}, contacts: []brevo.Contact{
		{ID: 1, ExtID: uA, Attributes: map[string]any{"W17_MARKETING_CONSENT": true}},  // consented: stays
		{ID: 2, ExtID: uB, Attributes: map[string]any{"W17_MARKETING_CONSENT": false}}, // refused: blacklisted
		{ID: 3, ExtID: uC},                         // never asked: blacklisted
		{ID: 4, ExtID: uD, EmailBlacklisted: true}, // already: untouched
		{ID: 5, Attributes: map[string]any{}},      // not the plugin's (a form): untouched
		{ID: 6, ExtID: "crm-42"},                   // not the plugin's: untouched
		{ID: 7, ExtID: uE, Attributes: map[string]any{"W17_MARKETING_CONSENT": true}}, // the plugin knows better
	}}
	l := &ledger{contacts: map[string]*pb.ContactRow{
		// Consented, then unsubscribed in Brevo: the plugin's state wins.
		uE: {UserId: uE, Consent: true, ConsentAt: timestamppb.New(day1), UnsubscribedAt: timestamppb.New(day2)},
	}}
	return f, l
}

// brevo/reconcile-once: the pass blacklists the plugin's subscribed contacts
// whose user has not consented, only those, and never subscribes anyone.
func TestReconcile_BlacklistsThePluginsContactsWithoutConsent(t *testing.T) {
	f, l := reconcileFixture()
	tl := tool(t, f, l, "all", "", "")
	done, err := tl.reconcileBlacklist(context.Background(), "replica-1")
	if err != nil || !done {
		t.Fatalf("done %v, err %v", done, err)
	}
	want := []string{uB + "|map[]|bl=true", uC + "|map[]|bl=true", uE + "|map[]|bl=true"}
	if strings.Join(f.updates, ";") != strings.Join(want, ";") {
		t.Errorf("updates = %v\nwant      %v", f.updates, want)
	}
	if len(f.upserts) != 0 {
		t.Errorf("the pass created contacts: %v", f.upserts)
	}
	if !l.recon[reconcileBlacklistName].finished {
		t.Error("the pass was not recorded as done")
	}
}

// brevo/reconcile-once: done once, it does not run again — on a restart or
// another replica.
func TestReconcile_RunsOncePerDeployment(t *testing.T) {
	f, l := reconcileFixture()
	if done, err := tool(t, f, l, "all", "", "").reconcileBlacklist(context.Background(), "replica-1"); !done || err != nil {
		t.Fatalf("first run: %v %v", done, err)
	}
	f.updates, f.listed = nil, nil
	for _, owner := range []string{"replica-1", "replica-2"} {
		done, err := tool(t, f, l, "all", "", "").reconcileBlacklist(context.Background(), owner)
		if !done || err != nil {
			t.Errorf("%s after the pass: done %v, err %v, want done", owner, done, err)
		}
	}
	if len(f.listed) != 0 || len(f.updates) != 0 {
		t.Errorf("the pass ran again: listed %v, updated %v", f.listed, f.updates)
	}
}

// brevo/reconcile-once: while another replica holds a live claim the pass is
// not run twice; a claim left unrenewed past the lease is taken over; a
// replica whose run failed takes its own claim back at once.
func TestReconcile_SafeUnderSeveralReplicas(t *testing.T) {
	f, l := reconcileFixture()
	l.recon = map[string]*reconRow{reconcileBlacklistName: {owner: "replica-1", claimed: time.Now()}}
	done, err := tool(t, f, l, "all", "", "").reconcileBlacklist(context.Background(), "replica-2")
	if done || !errors.Is(err, errReconcileElsewhere) || len(f.listed) != 0 {
		t.Fatalf("a live claim elsewhere: done %v, err %v, listed %v — want it left alone", done, err, f.listed)
	}
	l.recon[reconcileBlacklistName].claimed = time.Now().Add(-2 * reconcileLease)
	done, err = tool(t, f, l, "all", "", "").reconcileBlacklist(context.Background(), "replica-2")
	if !done || err != nil || l.recon[reconcileBlacklistName].owner != "replica-2" {
		t.Errorf("a stale claim: done %v, err %v, owner %s — want it taken over and finished", done, err, l.recon[reconcileBlacklistName].owner)
	}

	f, l = reconcileFixture()
	f.listErr = &brevo.Error{Status: 503}
	tl := tool(t, f, l, "all", "", "")
	if done, err := tl.reconcileBlacklist(context.Background(), "replica-1"); done || err == nil {
		t.Fatalf("Brevo down: done %v, err %v, want a retry", done, err)
	}
	f.listErr = nil
	if done, err := tl.reconcileBlacklist(context.Background(), "replica-1"); !done || err != nil {
		t.Errorf("the retry by the claim's owner: done %v, err %v", done, err)
	}
}

// brevo/reconcile-once: it runs in the background — the boot does not wait
// on Brevo — and retries until it is done.
func TestReconcile_InTheBackgroundUntilDone(t *testing.T) {
	f, l := reconcileFixture()
	f.listErr = &brevo.Error{Status: 503}
	lists := make(chan int, 16)
	f.onList = func(n int) {
		if n == 2 {
			f.listErr = nil // Brevo is back for the retry
		}
		select {
		case lists <- n:
		default:
		}
	}
	start := time.Now()
	stop := tool(t, f, l, "all", "", "").reconcileInBackground(time.Millisecond)
	defer stop()
	if time.Since(start) > 100*time.Millisecond {
		t.Error("starting the pass waited on Brevo")
	}
	timeout := time.After(2 * time.Second)
	for {
		select {
		case n := <-lists:
			if n >= 2 {
				return // retried after the failure
			}
		case <-timeout:
			t.Fatal("the pass was not retried after Brevo failed")
		}
	}
}

// ── review round 1: the races and the Brevo-side unsubscribe ───────────

func countBl(writes []string, v string) int {
	n := 0
	for _, w := range writes {
		if strings.HasSuffix(w, v) {
			n++
		}
	}
	return n
}

// brevo/address-change-keeps-subscription: an older yes and a newer no
// delivered at once — the no lands between the yes's read and its write — end
// as the no, and the yes never sends emailBlacklisted=false.
func TestConsent_AnOlderYesRacingANewerNoNeverSubscribes(t *testing.T) {
	f, l := &fakeBrevo{known: map[string]bool{"u1": true}}, &ledger{}
	tl := tool(t, f, l, "all", "", "")
	ctx := context.Background()
	l.beforeConsentWrite = func() {
		if err := tl.onConsentChanged(ctx, consentEvent("u1", false, day2)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day1)); err != nil {
		t.Fatal(err)
	}
	if c := l.contacts["u1"]; c.GetConsent() || !c.GetConsentAt().AsTime().Equal(day2) {
		t.Errorf("state = %+v, want the newer no", c)
	}
	if countBl(f.updates, "bl=false")+countBl(f.upserts, "bl=false") != 0 || f.blacklisted["u1"] != true {
		t.Errorf("the older yes subscribed the contact: %v %v", f.upserts, f.updates)
	}
}

// The newest yes is overtaken by a no between reading Brevo and writing it:
// the check after the write blacklists the contact again.
func TestConsent_ANoLandingDuringTheSubscribeWins(t *testing.T) {
	f := &fakeBrevo{known: map[string]bool{"u1": true}, blacklisted: map[string]bool{"u1": true}}
	l := &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", SentBlacklisted: true}}}
	tl := tool(t, f, l, "all", "", "")
	ctx := context.Background()
	f.onGet = func() {
		if err := tl.onConsentChanged(ctx, consentEvent("u1", false, day3)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day2)); err != nil {
		t.Fatal(err)
	}
	if !f.blacklisted["u1"] || last(f.updates) != "u1|map[W17_MARKETING_CONSENT:false W17_MARKETING_CONSENT_AT:2026-10-03]|bl=true" {
		t.Errorf("Brevo holds blacklisted=%v after %v, want the no to win", f.blacklisted["u1"], f.updates)
	}
}

// brevo/brevo-side-unsubscribe-stands: without the webhook, a person who
// unsubscribed in Brevo stays unsubscribed — an address change leaves the
// field alone, and a replayed consent finds Brevo blacklisting a contact the
// plugin had left subscribed: recorded, not undone. A consent decided after
// it subscribes again.
func TestContacts_ABrevoSideUnsubscribeStandsWithoutTheWebhook(t *testing.T) {
	f := &fakeBrevo{known: map[string]bool{"u1": true}, blacklisted: map[string]bool{"u1": true}} // unsubscribed in Brevo
	l := &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", Email: "a@x.example", Consent: true, ConsentAt: timestamppb.New(day1), SentBlacklisted: false}}}
	tl := tool(t, f, l, "all", "", "")
	ctx := context.Background()
	if err := tl.onUserUpdated(ctx, &pb.AuthUserUpdated{UserId: "u1", Email: "b@x.example"}); err != nil {
		t.Fatal(err)
	}
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day1)); err != nil { // a replay
		t.Fatal(err)
	}
	if countBl(f.updates, "bl=false")+countBl(f.upserts, "bl=false") != 0 || !f.blacklisted["u1"] {
		t.Fatalf("the Brevo-side unsubscribe was undone: %v %v", f.upserts, f.updates)
	}
	c := l.contacts["u1"]
	if c.GetUnsubscribedAt() == nil || !c.GetSentBlacklisted() {
		t.Errorf("state = %+v, want the unsubscribe recorded and Brevo's value kept", c)
	}
	later := time.Now().Add(time.Hour)
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, later)); err != nil {
		t.Fatal(err)
	}
	if f.blacklisted["u1"] {
		t.Errorf("a consent decided after the unsubscribe did not subscribe: %v", f.updates)
	}
}

// brevo_webhook/unsubscribe-writes-back: a redelivered day-2 unsubscribe
// after a day-3 consent does not cancel the consent: no write-back.
func TestIngestBrevo_ALateUnsubscribeDoesNotCancelANewerConsent(t *testing.T) {
	l := &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", Email: "a@x.example", Consent: true, ConsentAt: timestamppb.New(day3)}}}
	h := &hookCalls{}
	day2Unsubscribe := fmt.Sprintf(`{"event":"unsubscribe","email":"a@x.example","ts_event":%d}`, day2.Unix())
	resp, err := webhook(t, l, "s3cret", h).IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(day2Unsubscribe)})
	if err != nil {
		t.Fatal(err)
	}
	if len(h.got) != 0 || resp.GetUnsubscribed() != 0 {
		t.Errorf("hook calls %v: a late unsubscribe cancelled a newer consent", h.got)
	}
	if stateOf(l.contacts["u1"]).blacklisted() {
		t.Error("the newer consent no longer counts")
	}
}

// brevo/reconcile-once: 1001 contacts, one deleted after the first page —
// offset paging skips one; the pass repeats until nothing is left to do.
func TestReconcile_ADeletionMidPassSkipsNobody(t *testing.T) {
	f := &fakeBrevo{known: map[string]bool{}}
	for i := 0; i < 1001; i++ {
		id := fmt.Sprintf("0199a000-0000-7000-8000-%012x", i)
		f.known[id] = true
		f.contacts = append(f.contacts, brevo.Contact{ID: int64(i + 1), ExtID: id})
	}
	f.onList = func(n int) {
		if n == 2 {
			f.contacts = f.contacts[1:] // the first contact deleted after page 1
		}
	}
	l := &ledger{}
	done, err := tool(t, f, l, "all", "", "").reconcileBlacklist(context.Background(), "replica-1")
	if err != nil || !done {
		t.Fatalf("done %v, err %v", done, err)
	}
	for _, c := range f.contacts {
		if !f.blacklisted[c.ExtID] {
			t.Fatalf("contact %s was skipped", c.ExtID)
		}
	}
}

// ── review round 2 ──────────────────────────────────────────────────────

// A sign-up with the consent ticked: the yes is being written when the
// sign-up's UserCreated lands inside its read of Brevo and creates the contact
// blacklisted. That is the plugin's own blacklisting, not the person
// unsubscribing: the contact ends subscribed, with no unsubscribe recorded.
func TestConsent_ASignUpLandingDuringTheSubscribeIsNotAnUnsubscribe(t *testing.T) {
	f, l := &fakeBrevo{known: map[string]bool{}}, &ledger{}
	tl := tool(t, f, l, "all", "", "")
	ctx := context.Background()
	f.onGet = func() {
		if err := tl.onUserCreated(ctx, &pb.AuthUserCreated{UserId: "u1", Email: "a@x.example"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day1)); err != nil {
		t.Fatal(err)
	}
	if f.blacklisted["u1"] {
		t.Errorf("the consented sign-up ends blacklisted: upserts %v, updates %v", f.upserts, f.updates)
	}
	if c := l.contacts["u1"]; c.GetUnsubscribedAt() != nil || c.GetSentBlacklisted() {
		t.Errorf("state = %+v, want no unsubscribe and the subscribe recorded", c)
	}
}

// A sign-up with the consent ticked: the yes creates the contact
// subscribed, and UserCreated lands after it, or while it is under way —
// between UserCreated's update and its creation, or while UserCreated writes
// the blacklist it read from a row without the yes yet. The contact ends
// subscribed every time, with no unsubscribe recorded.
func TestContacts_UserCreatedAroundTheYesKeepsItSubscribed(t *testing.T) {
	for _, order := range []string{"yes first", "yes during the create", "yes during the blacklist"} {
		f, l := &fakeBrevo{known: map[string]bool{}}, &ledger{}
		tl := tool(t, f, l, "all", "", "")
		ctx := context.Background()
		yes := func() {
			if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day1)); err != nil {
				t.Fatal(err)
			}
		}
		switch order {
		case "yes first":
			yes()
		case "yes during the create":
			// The yes's state is written; its Brevo write lands between
			// UserCreated's 404 and its creation.
			l.contacts = map[string]*pb.ContactRow{"u1": {UserId: "u1", Consent: true, ConsentAt: timestamppb.New(day1)}}
			f.onCreate = yes
		case "yes during the blacklist":
			f.onUpsert = yes
		}
		if err := tl.onUserCreated(ctx, &pb.AuthUserCreated{UserId: "u1", Email: "a@x.example"}); err != nil {
			t.Fatal(err)
		}
		if f.blacklisted["u1"] || l.contacts["u1"].GetUnsubscribedAt() != nil {
			t.Errorf("%s: the consented contact ends blacklisted: upserts %v, updates %v", order, f.upserts, f.updates)
		}
	}
}

// brevo/reconcile-once: sign-ups during the pass only add contacts (one per
// page listed here, created blacklisted as the plugin now creates them); they
// shift nothing, and the pass finishes.
func TestReconcile_SignUpsDuringThePassDoNotStopIt(t *testing.T) {
	f := &fakeBrevo{known: map[string]bool{}}
	add := func(i int, blacklisted bool) {
		id := fmt.Sprintf("0199a000-0000-7000-8000-%012x", i)
		f.known[id] = true
		f.contacts = append(f.contacts, brevo.Contact{ID: int64(i + 1), ExtID: id, EmailBlacklisted: blacklisted})
	}
	for i := 0; i < 1001; i++ {
		add(i, false)
	}
	next := 1001
	f.onList = func(int) { add(next, true); next++ }
	done, err := tool(t, f, &ledger{}, "all", "", "").reconcileBlacklist(context.Background(), "replica-1")
	if err != nil || !done {
		t.Fatalf("done %v, err %v — growth kept the pass from finishing", done, err)
	}
}

// brevo/brevo-side-unsubscribe-stands: a contact Brevo created from an event
// (blacklisted, no address) for a user the plugin had not written — an
// account older than the activation, or one whose UserCreated came late — is
// not a person's unsubscribe: the user's first yes subscribes it.
func TestConsent_AContactAnEventCreatedIsNotAPersonsUnsubscribe(t *testing.T) {
	f, l := &fakeBrevo{}, &ledger{sent: map[string]bool{}}
	tl := tool(t, f, l, "all", "", "")
	ctx := context.Background()
	if err := tl.ConsumeMarketing(ctx, batch(record(1, createTask, "u1"))); err != nil {
		t.Fatal(err)
	}
	if !f.known["u1"] || !f.blacklisted["u1"] {
		t.Fatalf("precondition: the event did not create the contact blacklisted (known %v, blacklisted %v)", f.known["u1"], f.blacklisted["u1"])
	}
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day1)); err != nil {
		t.Fatal(err)
	}
	if f.blacklisted["u1"] {
		t.Errorf("the user said yes and stays blacklisted; updates=%v", f.updates)
	}
	if c := l.contacts["u1"]; c.GetUnsubscribedAt() != nil {
		t.Errorf("a Brevo-side unsubscribe was recorded for a contact the person never saw: %+v", c)
	}

	// The rule it relies on still holds: a contact the plugin subscribed and
	// Brevo then blacklists is the person's unsubscribe.
	f.blacklisted["u1"] = true                                                       // the person unsubscribed in Brevo
	if err := tl.onConsentChanged(ctx, consentEvent("u1", true, day1)); err != nil { // a replay
		t.Fatal(err)
	}
	if !f.blacklisted["u1"] || l.contacts["u1"].GetUnsubscribedAt() == nil {
		t.Errorf("a person's unsubscribe in Brevo was undone by a replayed yes: blacklisted %v, row %+v", f.blacklisted["u1"], l.contacts["u1"])
	}
}

// The statements the ledger models: a row EnsureContact or SetContactEmail
// inserts starts sent_blacklisted, and their update of an existing row
// leaves it alone.
func TestContactStatements_ANewRowStartsBlacklisted(t *testing.T) {
	src, err := os.ReadFile("../../proto/mutations/marketing_mutation.proto")
	if err != nil {
		t.Fatal(err)
	}
	for _, rpc := range []string{"EnsureContact", "SetContactEmail"} {
		start := bytes.Index(src, []byte("rpc "+rpc+"("))
		if start < 0 {
			t.Fatalf("%s not found", rpc)
		}
		end := bytes.Index(src[start:], []byte("};"))
		var dql strings.Builder
		for _, p := range regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(string(src[start:start+end]), -1) {
			dql.WriteString(p[1])
		}
		insert, update, _ := strings.Cut(dql.String(), "ON CONFLICT")
		if !strings.Contains(insert, "sent_blacklisted = TRUE") {
			t.Errorf("%s: a new row does not start sent_blacklisted: %s", rpc, dql.String())
		}
		if strings.Contains(update, "sent_blacklisted") {
			t.Errorf("%s: the update of an existing row touches sent_blacklisted: %s", rpc, dql.String())
		}
	}
}

// brevo/reconcile-once: a yes handled between the pass's read of the rows and
// its blacklisting write is not overwritten for good. The pass records its
// blacklisting first, writes it, and reads the row again: holding the newest
// yes, it subscribes the contact on that yes (the blacklist Brevo holds is its
// own, not the person's), as an address write does.
func TestReconcile_AConsentLandingDuringThePassStandsSubscribed(t *testing.T) {
	f := &fakeBrevo{known: map[string]bool{uC: true}, contacts: []brevo.Contact{{ID: 3, ExtID: uC}}}
	l := &ledger{contacts: map[string]*pb.ContactRow{}}
	tl := tool(t, f, l, "all", "", "")
	f.onUpdate = func() {
		// The person says yes now; the consent handler runs to its end
		// before the pass's write lands.
		if err := tl.onConsentChanged(context.Background(), &pb.AuthMarketingConsentChanged{UserId: uC, Consent: true, DecidedAt: timestamppb.New(day2)}); err != nil {
			t.Errorf("the consent: %v", err)
		}
	}
	if done, err := tl.reconcileBlacklist(context.Background(), "replica-1"); err != nil || !done {
		t.Fatalf("done %v, err %v", done, err)
	}
	if f.blacklisted[uC] {
		t.Errorf("the contact of a user who said yes during the pass was left blacklisted: updates %v", f.updates)
	}
	if c := l.contacts[uC]; c.GetSentBlacklisted() || !c.GetConsent() {
		t.Errorf("row = %+v, want the yes and sent_blacklisted false", c)
	}
}

// An unsubscribe dated in the future (a clock fault, or a forged body sent
// with the token) is dated now: recorded "in 2030", every consent decided
// before 2030 would read as older than it and stay blacklisted, and auth
// would be handed a withdrawal from the future.
func TestIngestBrevo_AFutureUnsubscribeIsDatedNow(t *testing.T) {
	l := &ledger{contacts: map[string]*pb.ContactRow{
		"u1": {UserId: "u1", Email: "a@x.example", Consent: true, ConsentAt: timestamppb.New(day1)},
	}}
	h := &hookCalls{}
	body := `{"event":"unsubscribe","email":"a@x.example","ts_event":1893456000}` // 2030-01-01
	before := time.Now().UTC()
	if _, err := webhook(t, l, "s3cret", h).IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(body)}); err != nil {
		t.Fatal(err)
	}
	got := l.contacts["u1"].GetUnsubscribedAt().AsTime()
	if got.After(time.Now().UTC()) || got.Before(before.Add(-time.Second)) {
		t.Errorf("unsubscribed_at = %v, want now", got)
	}
	if len(h.got) != 1 || strings.HasSuffix(h.got[0], "2030-01-01T00:00:00Z") {
		t.Errorf("the hook was handed %v, want a withdrawal dated now", h.got)
	}
}

// An UNAVAILABLE answered before the delivery wrote anything — the lookup of
// the first address failing — is marked replay-safe, so a w17 client sends
// it again (the SDK replays a handler's UNAVAILABLE only when so marked). One
// answered after an unsubscribe of the delivery was recorded, or after the
// hook was called, is not.
func TestIngestBrevo_OnlyAnUnavailableBeforeAnyWriteIsReplaySafe(t *testing.T) {
	down := status.Error(codes.Unavailable, "database unavailable")
	l := &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", Email: "a@x.example"}},
		byEmailErr: map[string]error{"z@x.example": down}}
	w := webhook(t, l, "s3cret", &hookCalls{})
	_, err := w.IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(`{"event":"unsubscribe","email":"z@x.example"}`)})
	if status.Code(err) != codes.Unavailable || !grpcerr.IsReplaySafe(err) {
		t.Errorf("the lookup failing first: %v (replay-safe %v), want a replay-safe Unavailable", err, grpcerr.IsReplaySafe(err))
	}
	_, err = w.IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(`[` + unsubscribe + `,{"event":"unsubscribe","email":"z@x.example"}]`)})
	if status.Code(err) != codes.Unavailable || grpcerr.IsReplaySafe(err) {
		t.Errorf("the lookup failing after a write: %v (replay-safe %v), want an Unavailable NOT marked replay-safe", err, grpcerr.IsReplaySafe(err))
	}
	failing := webhook(t, &ledger{contacts: map[string]*pb.ContactRow{"u1": {UserId: "u1", Email: "a@x.example"}}}, "s3cret", &hookCalls{err: errors.New("unreachable")})
	_, err = failing.IngestBrevo(withToken("s3cret"), &pb.IngestBrevoReq{RawPayload: []byte(unsubscribe)})
	if status.Code(err) != codes.Unavailable || grpcerr.IsReplaySafe(err) {
		t.Errorf("a failed hook: %v (replay-safe %v), want an Unavailable NOT marked replay-safe", err, grpcerr.IsReplaySafe(err))
	}
}

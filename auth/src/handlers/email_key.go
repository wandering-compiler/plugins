package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/wandering-compiler/plugins/auth/gen/pb"
	"github.com/wandering-compiler/sdk/go/core/observx/obscore"
)

// email_aliases: whether an address's aliases count as one mailbox.
const (
	// emailAliasesReject — the default: an account is unique per mailbox
	// (emailKey), so one inbox cannot hold several accounts.
	emailAliasesReject = "reject"
	// emailAliasesAllow — only case and surrounding spaces are ignored, the
	// behaviour before the setting existed.
	emailAliasesAllow = "allow"
)

func init() {
	configChecks = append(configChecks, checkEmailAliases)
}

// checkEmailAliases refuses an email_aliases value that is neither reject nor
// allow. Empty is the default (a handler built without the manifest).
func checkEmailAliases(h *AuthServiceHandler) error {
	switch h.EmailAliases {
	case "", emailAliasesReject, emailAliasesAllow:
		return nil
	}
	return fmt.Errorf("auth plugin: email_aliases=%q is neither %q nor %q", h.EmailAliases, emailAliasesReject, emailAliasesAllow)
}

// plusAddressingDomains are the providers whose `+` is sub-addressing:
// local+anything@domain is delivered to local@domain. Only a provider that
// documents it belongs here — a domain that is not listed keeps its `+`,
// because on an arbitrary mail server `a+b` may be a mailbox of its own.
//
// The Gmail pair also ignores dots in the local part (gmailDomains).
var plusAddressingDomains = map[string]bool{
	"gmail.com":      true,
	"googlemail.com": true,
	"outlook.com":    true,
	"hotmail.com":    true,
	"live.com":       true,
	"msn.com":        true,
	"icloud.com":     true,
	"me.com":         true,
	"mac.com":        true,
	"fastmail.com":   true,
	"fastmail.fm":    true,
	"proton.me":      true,
	"protonmail.com": true,
	"pm.me":          true,
}

// gmailDomains ignore dots in the local part, and are one domain:
// j.ane@googlemail.com is jane@gmail.com.
var gmailDomains = map[string]bool{
	"gmail.com":      true,
	"googlemail.com": true,
}

// emailKey is the mailbox an address delivers to (User.email_key): the
// address lower-cased and trimmed, then, for a provider in
// plusAddressingDomains, without the `+tag` of its local part, and for Gmail
// without the dots of its local part and with googlemail.com made gmail.com.
//
// Anything it cannot read as one local part and one domain — no `@`, more
// than one (a quoted local part), an empty side — is only lower-cased and
// trimmed: folding a shape it does not understand could make two mailboxes
// one. So is a fold that would leave the local part empty (`+x@gmail.com`).
// An internationalised domain is compared as written, never converted.
func emailKey(addr string) string {
	addr = normalizeEmail(addr)
	at := strings.IndexByte(addr, '@')
	if at <= 0 || at != strings.LastIndexByte(addr, '@') || at == len(addr)-1 {
		return addr
	}
	local, domain := addr[:at], addr[at+1:]
	if !plusAddressingDomains[domain] {
		return addr
	}
	if plus := strings.IndexByte(local, '+'); plus >= 0 {
		local = local[:plus]
	}
	if gmailDomains[domain] {
		local = strings.ReplaceAll(local, ".", "")
		domain = "gmail.com"
	}
	if local == "" {
		return addr
	}
	return local + "@" + domain
}

// emailKeyFor is the key this activation writes and matches for addr: its
// emailKey under email_aliases=reject, and "" under allow — written as NULL,
// and matching no row, so the address alone decides, as before the setting
// existed. Storing NULL rather than the lower-cased address under allow is
// what lets a project switch to reject later: the boot backfill keys every
// NULL row, where a key computed the other way would have to be found and
// recomputed.
func (h *AuthServiceHandler) emailKeyFor(addr string) string {
	if h.EmailAliases == emailAliasesAllow {
		return ""
	}
	return emailKey(addr)
}

// userByEmailReq is the lookup of an account by an address: the address
// (normalised) or its mailbox, the exact address first (GetUserByEmail).
func (h *AuthServiceHandler) userByEmailReq(addr string) *pb.GetUserByEmailReq {
	return &pb.GetUserByEmailReq{Email: normalizeEmail(addr), EmailKey: h.emailKeyFor(addr)}
}

// sameMailbox reports whether two addresses are one mailbox in this
// activation: equal once normalised, or (reject) equal keys. An invitation
// bound to jane@gmail.com is the account jane+work@gmail.com's.
func (h *AuthServiceHandler) sameMailbox(a, b string) bool {
	if normalizeEmail(a) == normalizeEmail(b) {
		return true
	}
	ka := h.emailKeyFor(a)
	return ka != "" && ka == h.emailKeyFor(b)
}

// ── the boot backfill ───────────────────────────────────────────────

// emailKeyBackfillBatch is how many accounts one read of the backfill takes.
// A var so a test can page over a few.
var emailKeyBackfillBatch int32 = 200

// emailKeyBackfillRetry bounds the wait between failed passes (a storage
// tier not up yet, the column not migrated yet): 30 s doubling to 10 min.
var (
	emailKeyBackfillFirstRetry = 30 * time.Second
	emailKeyBackfillMaxRetry   = 10 * time.Minute
)

// reportEmailKeyCollision reports two accounts on one mailbox. A var so a
// test can read what is reported.
var reportEmailKeyCollision = func(ctx context.Context, err error) {
	slog.WarnContext(ctx, "auth: "+err.Error())
	obscore.ReportError(ctx, err)
}

// reportEmailKeyBackfillFailure reports a pass that did not finish; it is
// retried. A var for the tests.
var reportEmailKeyBackfillFailure = func(ctx context.Context, err error) {
	slog.ErrorContext(ctx, "auth: email key backfill did not finish; retrying", "err", err)
	obscore.ReportError(ctx, fmt.Errorf("auth: email key backfill: %w", err))
}

// emailKeyCollisionError is a mailbox two existing accounts share.
type emailKeyCollisionError struct{ kept, without string }

func (e emailKeyCollisionError) Error() string {
	// Ids only: the address is personal data, and the ids are enough to find
	// both accounts in the admin.
	return fmt.Sprintf("email key collision: accounts %s and %s are one mailbox; %s (the older) holds the key, %s keeps none and signs in with its exact address only — never merged, resolve by changing or erasing one",
		e.kept, e.without, e.kept, e.without)
}

// emailKeyBackfill is the backfill goroutine's handle: Shutdown stops it.
type emailKeyBackfill struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// backfillMu guards AuthServiceHandler.backfill.
var backfillMu sync.Mutex

// StartEmailKeyBackfill gives every account written before User.email_key
// its key, in the background, from RegisterPlugin. Nothing under
// email_aliases=allow, which writes no keys.
//
// At boot because a plugin has no other place for a data step: its schema
// reaches a project through the project's own generated migrations, which
// carry no plugin-authored data. The pass is idempotent and safe on several
// replicas at once — every write is guarded on the row still having no key,
// and the key's unique index decides between two accounts — so each replica
// runs it, and once every account is keyed a pass reads one empty batch.
// A pass that fails (the storage tier not up yet, the column not migrated
// yet) is reported and retried, with a growing wait, until one finishes.
func (h *AuthServiceHandler) StartEmailKeyBackfill() {
	if h.EmailAliases == emailAliasesAllow {
		return
	}
	backfillMu.Lock()
	defer backfillMu.Unlock()
	if h.backfill != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &emailKeyBackfill{cancel: cancel, done: make(chan struct{})}
	h.backfill = b
	go func() {
		defer close(b.done)
		h.runEmailKeyBackfill(ctx)
	}()
}

// stopEmailKeyBackfill ends the backfill and waits for it, or for ctx.
func (h *AuthServiceHandler) stopEmailKeyBackfill(ctx context.Context) error {
	backfillMu.Lock()
	b := h.backfill
	backfillMu.Unlock()
	if b == nil {
		return nil
	}
	b.cancel()
	select {
	case <-b.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *AuthServiceHandler) runEmailKeyBackfill(ctx context.Context) {
	wait := emailKeyBackfillFirstRetry
	for {
		err := h.emailKeyBackfillPass(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		reportEmailKeyBackfillFailure(ctx, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, emailKeyBackfillMaxRetry)
	}
}

// emailKeyBackfillPass keys every account without a key, oldest first, in
// batches over the keyset (created_at, id). A panic is an error of the pass,
// not of the bundle: this runs outside any request.
func (h *AuthServiceHandler) emailKeyBackfillPass(ctx context.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	afterAt := timestamppb.New(time.Unix(0, 0))
	afterID := "00000000-0000-0000-0000-000000000000"
	for {
		resp, err := h.Query.ListUsersWithoutEmailKey(ctx, &pb.ListUsersWithoutEmailKeyReq{
			AfterCreatedAt: afterAt,
			AfterId:        afterID,
			Limit:          emailKeyBackfillBatch,
		})
		if err := notFoundOK(err); err != nil {
			return err
		}
		users := resp.GetUsers()
		for _, u := range users {
			if err := h.backfillEmailKey(ctx, u); err != nil {
				return err
			}
			afterAt, afterID = u.GetCreatedAt(), u.GetId()
		}
		if len(users) < int(emailKeyBackfillBatch) {
			return nil
		}
	}
}

// backfillEmailKey gives one account its key, under the collision rule:
// never merge; the OLDER of two accounts on one mailbox holds the key, the
// later one keeps NULL (it still signs in with its exact address — every
// lookup tries that first), and the pair is reported. An account that signed
// up between the deploy and this pass may hold the key of an older one: the
// key then moves to the older (MoveUserEmailKey).
//
// A write that lost a race (another replica, a sign-up) reads again; three
// rounds, then the account is left for the next boot.
func (h *AuthServiceHandler) backfillEmailKey(ctx context.Context, u *pb.UserWithoutEmailKey) error {
	key := emailKey(u.GetEmail())
	if key == "" {
		return nil
	}
	for range 3 {
		holder, err := h.Query.GetUserByEmailKey(ctx, &pb.GetUserByEmailKeyReq{EmailKey: key})
		if status.Code(err) == codes.NotFound || (err == nil && holder.GetId() == "") {
			_, err := h.Mutation.SetUserEmailKey(ctx, &pb.SetUserEmailKeyReq{UserId: u.GetId(), EmailKey: key})
			switch {
			case err == nil, status.Code(err) == codes.NotFound:
				// Keyed — here, or by another replica first.
				return nil
			case isEmailTaken(err):
				continue // somebody took the key meanwhile: read the holder
			default:
				return err
			}
		}
		if err != nil {
			return err
		}
		if holder.GetId() == u.GetId() {
			return nil
		}
		if olderAccount(holder.GetCreatedAt(), holder.GetId(), u.GetCreatedAt(), u.GetId()) {
			reportEmailKeyCollision(ctx, emailKeyCollisionError{kept: holder.GetId(), without: u.GetId()})
			return nil
		}
		_, err = h.Mutation.MoveUserEmailKey(ctx, &pb.MoveUserEmailKeyReq{UserId: u.GetId(), HolderId: holder.GetId(), EmailKey: key})
		switch {
		case err == nil:
			reportEmailKeyCollision(ctx, emailKeyCollisionError{kept: u.GetId(), without: holder.GetId()})
			return nil
		case status.Code(err) == codes.NotFound, isEmailTaken(err):
			continue // the holder or this account changed meanwhile
		default:
			return err
		}
	}
	return nil
}

// olderAccount orders two accounts by (created_at, id): ids are UUIDv7, so
// the id breaks a tie the way creation did.
func olderAccount(aAt *timestamppb.Timestamp, aID string, bAt *timestamppb.Timestamp, bID string) bool {
	at, bt := aAt.AsTime(), bAt.AsTime()
	if !at.Equal(bt) {
		return at.Before(bt)
	}
	return aID < bID
}

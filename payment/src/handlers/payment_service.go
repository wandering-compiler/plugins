// Package handlers holds the payment plugin's authored business logic —
// the PaymentService implementation. Storage primitives (PaymentQuery /
// PaymentMutation) are codegen-emitted from DQL; this layer composes
// them with the backend driver (provider API calls).
package handlers

import (
	"context"
	"errors"
	"fmt"
	"github.com/wandering-compiler/sdk/go/core/grpcerr"
	"github.com/wandering-compiler/sdk/go/lib/typere"
	distxpb "github.com/wandering-compiler/sdk/go/pb/common/distx"
	"github.com/wandering-compiler/sdk/go/service/tx/distx"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wandering-compiler/plugins/payment/lib/backend"

	pb "github.com/wandering-compiler/plugins/payment/gen/pb"
)

// PaymentServiceHandler implements pb.PaymentServiceServer. Constructed
// once per activation by RegisterPlugin with the in-process storage
// clients + the configured backend driver.
type PaymentServiceHandler struct {
	Query    pb.PaymentQueryClient
	Mutation pb.PaymentMutationClient
	Backend  backend.Backend

	// WebhookSecret verifies inbound Stripe webhook signatures (read by
	// the stripe_webhooks-gated IngestStripe in webhook_stripe.go).
	WebhookSecret string
	// DefaultCurrency (ISO-4217, lowercase) applies when a charge omits
	// a currency.
	DefaultCurrency string
	// PreviousInstallMarks are the installation marks this installation
	// wrote under earlier webhook signing secrets (previous_install_marks):
	// objects carrying one are still its own (markedHere).
	PreviousInstallMarks []string

	// DistTx + Connection open the transaction RefundPayment holds a
	// payment's row lock in (underRefundLock). Wired by RegisterPlugin;
	// ValidateConfig refuses a handler without DistTx.
	DistTx     distxpb.W17DistributedTransactionClient
	Connection string
}

// ValidateConfig fails loud at startup on a mis-wired handler so a
// bundle never boots half-configured.
func ValidateConfig(h *PaymentServiceHandler) error {
	if h.Backend == nil {
		return fmt.Errorf("payment plugin: no backend configured")
	}
	if h.Query == nil || h.Mutation == nil {
		return fmt.Errorf("payment plugin: storage clients not wired")
	}
	// Without it every refund is refused (underRefundLock): an unlocked
	// remaining-amount check lets two refunds both pass it.
	if h.DistTx == nil {
		return fmt.Errorf("payment plugin: no distributed-transaction client wired (refunds need it)")
	}
	// With webhooks on, a bundle without the signing secret boots and then
	// refuses every delivery: payments stay pending forever and nothing says
	// why until someone reads the provider's dashboard. A blank value (a
	// secret file holding only a newline) fails every delivery the same way.
	if webhooksStaged && strings.TrimSpace(h.WebhookSecret) == "" {
		return fmt.Errorf("payment plugin: webhook_signing_secret is required while stripe_webhooks is on")
	}
	return nil
}

// webhooksStaged is set by handlers/webhook_stripe.go, which is staged only
// with the stripe_webhooks feature.
var webhooksStaged bool

// Shutdown is the bundle drain hook. No background work.
func (h *PaymentServiceHandler) Shutdown(context.Context) error { return nil }

// CreateCustomer establishes the principal ↔ provider-customer link:
// create the provider customer object, then persist the local row.
//
// Idempotent per principal: an existing link is returned as is. It used
// to create a second provider customer on every call and then fail the
// local INSERT on the unique user_id — an orphan provider object per
// repeated call, and an error for a principal that was set up fine.
func (h *PaymentServiceHandler) CreateCustomer(ctx context.Context, req *pb.NewCustomerReq) (*pb.NewCustomerResp, error) {
	// Through the gateway this acts for the signed-in caller only; see
	// actingFor.
	uid, err := actingFor(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}
	req.UserId = uid
	if req.GetUserId() == "" {
		return nil, invalidArg("user_id is required")
	}
	got, err := h.Query.GetCustomerByUserId(ctx, &pb.GetCustomerByUserIdReq{UserId: req.GetUserId()})
	if err != nil && !absent(err) {
		return nil, beforeAnyEffect(err)
	}
	if c := got.GetCustomer(); c != nil {
		return &pb.NewCustomerResp{Customer: c}, nil
	}
	c, err := h.createCustomer(ctx, req.GetUserId(), req.GetEmail())
	if err != nil {
		return nil, err
	}
	return &pb.NewCustomerResp{Customer: c}, nil
}

// createCustomer creates the provider customer and persists the link.
// Two first-charges for one principal can race past the existence check;
// the loser's INSERT hits the unique user_id, and the winner's row is
// the answer. The create carries an idempotency key derived from what it
// sends (base gap 3), so the provider returns the SAME customer to a retry
// or a racing twin within its window instead of a second, unreferenced one;
// a different address is a different create, and a different key.
func (h *PaymentServiceHandler) createCustomer(ctx context.Context, userID, email string) (*pb.Customer, error) {
	// The address the row will hold is checked before the provider customer
	// exists, not by the insert after it.
	if email != "" && (utf8.RuneCountInString(email) > maxEmail || !typere.ValidEmail(email)) {
		return nil, grpcerr.User(ctx, codes.InvalidArgument, codeEmailInvalid, MsgEmailInvalid, grpcerr.WithDev("email is not an address the customer can be recorded with"))
	}
	install := h.installID()
	providerID, err := h.Backend.EnsureCustomer(ctx, backend.CustomerSpec{
		UserID: userID, Email: email, Install: install,
		IdempotencyKey: scopedKey("customer", install, userID, email),
	})
	if err != nil {
		return nil, providerFailure(ctx, err)
	}
	created, err := h.Mutation.CreateCustomer(ctx, &pb.CreateCustomerReq{
		UserId:             userID,
		ProviderCustomerId: providerID,
		Email:              email,
	})
	if err == nil {
		return created.GetCustomer(), nil
	}
	if constraintCode(err) == codeUniqueViolation {
		if got, gerr := h.Query.GetCustomerByUserId(ctx, &pb.GetCustomerByUserIdReq{UserId: userID}); gerr == nil && got.GetCustomer() != nil {
			return got.GetCustomer(), nil
		}
	}
	return nil, err
}

// CreatePayment creates a charge: ensure the Customer exists, call the
// backend to create the provider payment (idempotency-keyed), then
// persist the local Payment at its initial status.
func (h *PaymentServiceHandler) CreatePayment(ctx context.Context, req *pb.ChargeReq) (*pb.ChargeResp, error) {
	// Through the gateway this acts for the signed-in caller only; see
	// actingFor.
	uid, err := actingFor(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}
	req.UserId = uid
	if req.GetUserId() == "" {
		return nil, invalidArg("user_id is required")
	}
	amount := req.GetAmount()
	if amount == 0 {
		return nil, grpcerr.User(ctx, codes.InvalidArgument, codeAmountRequired, MsgAmountRequired, grpcerr.WithDev("amount is required"))
	}
	// Reject a non-positive amount before the provider call — a
	// negative amount reaches Stripe as a credit/reversal (customer credited
	// instead of charged), a zero is a meaningless charge.
	if !isPositiveAmount(amount) {
		return nil, grpcerr.User(ctx, codes.InvalidArgument, codeAmountNotPositive, MsgAmountNotPositive, grpcerr.WithDev("amount must be positive (ten-thousandths of the major unit: 19.99 is 199900)"))
	}
	currency, err := h.chargeCurrency(ctx, req.GetCurrency())
	if err != nil {
		return nil, err
	}
	if err := idempotencyKeyTooLong(req.GetIdempotencyKey()); err != nil {
		return nil, err
	}
	// Checked here, not by the insert after the provider call: refused there,
	// the intent already existed and a retry under the key replayed it and
	// failed the same way, for ever.
	if utf8.RuneCountInString(req.GetDescription()) > maxDescription {
		return nil, grpcerr.User(ctx, codes.InvalidArgument, codeDescriptionTooLong, MsgDescriptionTooLong,
			grpcerr.WithDev(fmt.Sprintf("description is longer than %d characters", maxDescription)),
			grpcerr.WithParams(map[string]string{"max": strconv.Itoa(maxDescription)}))
	}

	cust, err := h.resolveCustomer(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}
	payment, clientSecret, err := h.charge(ctx, cust, amount, currency, req.GetIdempotencyKey(), req.GetDescription(), backend.OriginCharge)
	if err != nil {
		return nil, err
	}
	return &pb.ChargeResp{Payment: payment, ClientSecret: clientSecret}, nil
}

// maxDescription and maxEmail are the max_len of Payment.description and
// Customer.email (proto/types/models.proto), in characters.
const (
	maxDescription = 500
	maxEmail       = 320
)

// chargeCurrency normalises a request currency, falling back to the
// configured default, and refuses anything that is not a 3-letter code.
func (h *PaymentServiceHandler) chargeCurrency(ctx context.Context, reqCurrency string) (string, error) {
	currency := strings.ToLower(strings.TrimSpace(reqCurrency))
	if currency == "" {
		currency = h.DefaultCurrency
	}
	if currency == "" {
		return "", invalidArg("currency is required (no default_currency configured)")
	}
	if !isCurrencyCode(currency) {
		return "", grpcerr.User(ctx, codes.InvalidArgument, codeCurrencyInvalid, MsgCurrencyInvalid, grpcerr.WithDev("currency must be a 3-letter ISO-4217 code"))
	}
	return currency, nil
}

// charge creates the provider payment and persists the local Payment —
// the shared core of CreatePayment and TopUpCredit.
//
// A retry with the same idempotency key is answered with the payment the
// first attempt recorded. The provider replays the same object for the
// same key, so the local INSERT hits the unique provider_payment_id /
// idempotency_key; that used to come back to the caller as a raw
// InvalidArgument UNIQUE_VIOLATION — a retry of a charge that HAD
// worked read as a failure, the opposite of what the key promises.
//
// The replayed row is returned only when it is provably this request's:
// same provider object, same idempotency key, same customer. Anything
// else (the key reused after the provider's own idempotency window
// expired, so the provider minted a NEW object while the key still
// names an older local row) is AlreadyExists — never another payment.
//
// callerKey is the request's own key, empty when it sent none. See
// chargeKey for what is stored and sent to the provider.
func (h *PaymentServiceHandler) charge(ctx context.Context, cust *pb.Customer, amount int64, currency, callerKey, description, origin string) (*pb.Payment, string, error) {
	idemKey, err := h.chargeKey(ctx, cust, origin, callerKey)
	if err != nil {
		return nil, "", err
	}
	if callerKey != "" {
		recorded, err := h.recordedCharge(ctx, cust, idemKey, amount, currency)
		if err != nil || recorded != nil {
			return recorded, "", err
		}
	}
	pr, err := h.Backend.CreatePayment(ctx, backend.PaymentSpec{
		ProviderCustomerID: cust.GetProviderCustomerId(),
		Amount:             backend.Money{Amount: amount, Currency: currency},
		IdempotencyKey:     idemKey,
		Description:        description,
		Origin:             origin,
		Install:            h.installID(),
	})
	if err != nil {
		return nil, "", providerFailure(ctx, err)
	}

	created, err := h.Mutation.CreatePayment(ctx, &pb.CreatePaymentReq{
		CustomerId:        cust.GetId(),
		ProviderPaymentId: pr.ProviderPaymentID,
		Amount:            amount,
		Currency:          currency,
		Status:            int32(mapInitialStatus(pr.Status)),
		IdempotencyKey:    idemKey,
		Description:       description,
	})
	if err == nil {
		return created.GetPayment(), pr.ClientSecret, nil
	}
	if constraintCode(err) != codeUniqueViolation {
		return nil, "", err
	}
	got, gerr := h.Query.GetPaymentByProviderId(ctx, &pb.GetPaymentByProviderIdReq{ProviderPaymentId: pr.ProviderPaymentID})
	if gerr != nil && !absent(gerr) {
		return nil, "", gerr
	}
	// A row the provider reconciliation recorded for this intent carries its
	// stand-in key (the intent does not hold the one it was created under):
	// the provider replayed this very intent for this request's key, so the
	// row is this request's too.
	if p := got.GetPayment(); p != nil && p.GetCustomerId() == cust.GetId() &&
		(p.GetIdempotencyKey() == idemKey || p.GetIdempotencyKey() == reconciledChargeKey(pr.ProviderPaymentID)) {
		return p, pr.ClientSecret, nil
	}
	return nil, "", grpcerr.User(ctx, codes.AlreadyExists, codeRequestReused, MsgRequestReused, grpcerr.WithDev("idempotency_key already used for a different payment"))
}

// recordedCharge answers a retried charge from the local row, before the
// provider is asked (base gap 2): the provider forgets an idempotency key after
// its window (a day), and a retry after that minted a NEW, unconfirmed intent —
// an orphan at the provider — and answered AlreadyExists instead of the
// payment the key recorded.
//
// Only a payment past confirmation is answered here: SUCCEEDED, FAILED,
// CANCELED, REFUNDED, or PROCESSING (confirmed, the outcome pending). Those
// need no client secret. One still REQUIRES_ACTION goes to the provider as
// before: inside the window the provider replays it WITH the secret the client
// needs to confirm it, and nothing stores that secret here. A recorded payment
// of another customer, or of another amount or currency under the same key,
// is AlreadyExists — the key names a different payment.
func (h *PaymentServiceHandler) recordedCharge(ctx context.Context, cust *pb.Customer, idemKey string, amount int64, currency string) (*pb.Payment, error) {
	got, err := h.Query.GetPaymentByIdempotencyKey(ctx, &pb.GetPaymentByIdempotencyKeyReq{IdempotencyKey: idemKey})
	if err != nil {
		if absent(err) {
			return nil, nil
		}
		return nil, err
	}
	p := got.GetPayment()
	if p == nil {
		return nil, nil
	}
	if p.GetCustomerId() != cust.GetId() || p.GetAmount() != amount || !strings.EqualFold(p.GetCurrency(), currency) {
		return nil, grpcerr.User(ctx, codes.AlreadyExists, codeRequestReused, MsgRequestReused, grpcerr.WithDev("idempotency_key already used for a different payment"))
	}
	switch p.GetStatus() {
	case pb.Payment_SUCCEEDED, pb.Payment_FAILED, pb.Payment_CANCELED, pb.Payment_REFUNDED, pb.Payment_PROCESSING, pb.Payment_AMOUNT_MISMATCH:
		return p, nil
	}
	return nil, nil
}

// chargeKey is the key a charge is stored under and sent to the provider
// with: the caller's key scoped by the kind of charge and by the principal,
// or a fresh one when the caller sent none.
//
// A caller's key names one of THEIR charges. Stored and sent as it came, it
// was one key space for every principal and both kinds of charge: a key
// another account had used ("order-1" is an obvious choice) made the provider
// refuse the request as a reuse with different parameters, and so did a
// top-up under a key a payment had used.
//
// A payment an earlier version recorded under the caller's raw key keeps that
// key, so a retry of it is still the same payment rather than a second one.
// Only the caller's own payment of the same kind is such a retry: a top-up
// under the raw key of an earlier payment (or the reverse) is another charge,
// and sent under the raw key the provider would refuse it as a reuse.
func (h *PaymentServiceHandler) chargeKey(ctx context.Context, cust *pb.Customer, origin, callerKey string) (string, error) {
	if callerKey == "" {
		return idempotencyKeyOrNew(""), nil
	}
	if !strings.HasPrefix(callerKey, scopedKeyPrefix) {
		got, err := h.Query.GetPaymentByIdempotencyKey(ctx, &pb.GetPaymentByIdempotencyKeyReq{IdempotencyKey: callerKey})
		if err != nil && !absent(err) {
			return "", err
		}
		if p := got.GetPayment(); p != nil && cust.GetId() != "" && p.GetCustomerId() == cust.GetId() {
			other, err := otherKindOfCharge(ctx, h, p, origin)
			if err != nil {
				return "", err
			}
			if !other {
				return callerKey, nil
			}
		}
	}
	return scopedKey("charge", origin, cust.GetUserId(), callerKey), nil
}

// reconciledChargeKey is the idempotency key of a Payment row the provider
// reconciliation recorded for an intent whose own row never landed. The
// intent does not carry the key it was created under (the provider holds it
// for a day, and never shows it), and the column is unique and required; the
// provider id is unique too, so the stand-in is. In the scoped-key namespace,
// so no caller's key can name it.
func reconciledChargeKey(providerPaymentID string) string {
	return scopedKey("charge", "reconciled", providerPaymentID)
}

// customerByProviderID is the local link of a provider customer, nil when
// there is none.
func (h *PaymentServiceHandler) customerByProviderID(ctx context.Context, providerCustomerID string) (*pb.Customer, error) {
	got, err := h.Query.GetCustomerByProviderId(ctx, &pb.GetCustomerByProviderIdReq{ProviderCustomerId: providerCustomerID})
	if err != nil && !absent(err) {
		return nil, err
	}
	return got.GetCustomer(), nil
}

// topupDescription is the description every version gave a top-up's payment.
const topupDescription = "credit top-up"

// otherKindOfCharge reports whether p is certainly not of the kind origin
// names. When that cannot be told, p counts as the same kind: adopting its
// key for another kind only makes the provider refuse the charge, while
// scoping a genuine retry would create a second intent for one charge.
//
// A top-up's payment always carries topupDescription, so a payment without it
// is no top-up. A payment with it may be either (a caller can describe a
// payment so); its CreditTopup row says it is a top-up (isTopupPayment).
func otherKindOfCharge(ctx context.Context, h *PaymentServiceHandler, p *pb.Payment, origin string) (bool, error) {
	if p.GetDescription() != topupDescription {
		return origin == backend.OriginTopup, nil
	}
	if origin == backend.OriginTopup {
		return false, nil
	}
	return isTopupPayment(ctx, h, p)
}

// isTopupPayment reports whether p is a recorded top-up. Base: false, since
// the top-up records exist only under `prepaid`; handlers/prepaid.go installs
// the real one.
var isTopupPayment = func(ctx context.Context, h *PaymentServiceHandler, p *pb.Payment) (bool, error) {
	return false, nil
}

// RefundPayment reverses a payment, via the provider, and records the local
// Refund. An empty amount refunds what remains of the payment — all of it, or
// the rest after partial refunds, as the provider's own refund without an
// amount does — resolved under the payment's row lock.
func (h *PaymentServiceHandler) RefundPayment(ctx context.Context, req *pb.RefundPaymentReq) (*pb.RefundPaymentResp, error) {
	if req.GetPaymentId() == "" {
		return nil, invalidArg("payment_id is required")
	}
	// The idempotency key IS the provider Idempotency-Key for
	// the refund, so it must be unique per distinct refund and stable
	// across retries. Deriving it from (payment_id, amount) — as this
	// handler used to — collided two legitimate same-amount partial
	// refunds into one provider replay, silently shorting the customer.
	// The caller owns it now (mirrors GrantCredit / ReportUsage).
	if req.GetIdempotencyKey() == "" {
		return nil, invalidArg("idempotency_key is required (the refund must be idempotent; supply a unique key per distinct refund)")
	}
	if err := idempotencyKeyTooLong(req.GetIdempotencyKey()); err != nil {
		return nil, err
	}
	// A partial amount is validated like every other amount: a negative
	// one used to go to the provider as is.
	amount := req.GetAmount()
	if amount != 0 && !isPositiveAmount(amount) {
		return nil, invalidArg("amount must be positive (or 0 for what remains of the payment)")
	}
	// Until the lock below, nothing is written and nothing is asked of the
	// provider but reads: an UNAVAILABLE here is replay-safe.
	got, err := h.Query.GetPayment(ctx, &pb.GetPaymentReq{Id: req.GetPaymentId()})
	if err != nil {
		return nil, beforeAnyEffect(err)
	}
	payment := got.GetPayment()
	if payment == nil {
		return nil, notFound("payment not found")
	}
	// amount = 0 is "what remains": resolved under the lock (refundAllowed);
	// the key lookups below judge a refund the key already names by restOf.
	rest := amount == 0

	// The key is looked up HERE, before the provider is asked. The provider
	// remembers an idempotency key for a day; a retry after that used to
	// refund a second time — the local row was found only by the provider's
	// NEW refund id, which matched nothing.
	storedKey := refundKey(req.GetIdempotencyKey())
	if prior, err := h.refundByKey(ctx, storedKey); err != nil || prior != nil {
		if err != nil {
			return nil, beforeAnyEffect(err)
		}
		if rest {
			if amount, err = h.restOf(ctx, payment, prior.GetAmount(), prior); err != nil {
				return nil, beforeAnyEffect(err)
			}
		}
		resp, err := sameRefund(prior, payment, amount)
		if err != nil {
			return nil, err
		}
		// A retry is where a first attempt's missed follow-ups are caught up:
		// the status settle (no-op once REFUNDED), and a top-up's credit
		// (no-op once reconciled).
		h.markRefundedIfFull(ctx, payment)
		if err := reconcileTopupCredit(ctx, h, payment); err != nil {
			return nil, err
		}
		return resp, nil
	}

	// The provider gets the caller's key VERBATIM, so one key names one
	// refund account-wide, and the stored key (refundKey) has the same scope.
	//
	// Not a payment-scoped key, although that would let one caller key name
	// a refund on each of several payments: every released version sent the
	// raw key, and its only replay protection was the provider's memory of
	// that key. A refund made before an upgrade and retried after it (within
	// the provider's day) would reach the provider under a NEW key, and the
	// provider would refund a second time — the pre-upgrade row has no stored
	// key to stop it. The raw key keeps that retry a replay. The cost is only
	// a refusal: a key reused on another payment is InvalidArgument (from the
	// lookup above, or — while the first refund's row is missing — from the
	// provider's own idempotency check), never money.
	//
	// No local row does not mean no refund: the provider may have made it on
	// an earlier attempt whose local insert then failed. Within a day the
	// provider's idempotency check replays it; after that only the key in the
	// refund's metadata recognises it, so ask before refunding again.
	res, found, err := h.Backend.FindRefund(ctx, payment.GetProviderPaymentId(), req.GetIdempotencyKey())
	if err != nil {
		return nil, beforeAnyEffect(providerFailure(ctx, err))
	}
	if found && rest {
		local, err := h.Query.GetRefundByProviderId(ctx, &pb.GetRefundByProviderIdReq{ProviderRefundId: res.ProviderRefundID})
		if err != nil && !absent(err) {
			return nil, beforeAnyEffect(err)
		}
		if amount, err = h.restOf(ctx, payment, res.Amount.Amount, local.GetRefund()); err != nil {
			return nil, beforeAnyEffect(err)
		}
	}
	if found && res.Amount.Amount != amount {
		// The key names a refund of another amount, which the provider's
		// idempotency check would refuse too: answered like sameRefund.
		return nil, status.Error(codes.AlreadyExists, "idempotency_key already used for a different refund")
	}
	var resp *pb.RefundPaymentResp
	var fresh bool
	if found {
		resp, fresh, err = h.recordOwnRefund(ctx, ctx, payment, res, amount, storedKey)
	} else {
		// Checked, made and recorded under the payment's row lock: a second
		// refund of this payment waits here and then counts the first one
		// (refundAllowed). The Refund row is written INSIDE the transaction
		// that holds the lock (txCtx) and commits with it — its foreign key
		// to the locked payment row is checked on the lock holder's own
		// connection. Written on another connection, that check waits for
		// the lock this call holds until the transaction times out.
		err = h.underRefundLock(ctx, payment.GetId(), func(ctx, txCtx context.Context, locked *pb.LockPaymentForRefundResp) (bool, error) {
			var err error
			if amount, err = h.refundAllowed(ctx, txCtx, payment, locked, req.GetAmount()); err != nil {
				// Reads only, in a transaction that is rolled back.
				return false, beforeAnyEffect(err)
			}
			// A top-up's credit leaves with its money (prepaid; no-op
			// otherwise). Taken before the provider is asked, so a refund of
			// spent credit is refused instead of paid out.
			undo, err := takeBackRefundedCredit(ctx, h, payment, amount, req.GetIdempotencyKey())
			if err != nil {
				return false, err
			}
			res, err = h.Backend.RefundPayment(ctx, payment.GetProviderPaymentId(),
				backend.Money{Amount: amount, Currency: refundCurrency(payment)},
				req.GetIdempotencyKey())
			if err != nil {
				// A refusal the provider will repeat on every retry gives the
				// credit back; a transient failure keeps it taken, for the retry.
				// An undo that fails is reported as transient, so the caller
				// retries and the retry gives the credit back; reporting the
				// permanent refusal instead would strand it.
				if undo != nil && (errors.Is(err, backend.ErrInvalidRequest) || errors.Is(err, backend.ErrDeclined)) {
					if uerr := undo(); uerr != nil {
						// The provider's text stays in the log, like every other
						// provider failure: it can carry the request's details.
						slog.Warn("payment: refund refused, credit not given back yet", "err", err, "undo_err", uerr)
						return false, status.Error(codes.Unavailable, "payment: the refund was refused and its credit could not be given back yet; retry")
					}
				}
				return false, providerFailure(ctx, err)
			}
			resp, fresh, err = h.recordOwnRefund(ctx, txCtx, payment, res, amount, storedKey)
			// Only a row this call inserted is the transaction's to commit;
			// an answer found in another writer's row wrote nothing here.
			return fresh, err
		})
	}
	if err != nil {
		return nil, err
	}
	if !fresh {
		return resp, nil
	}
	// After the lock is released: the status settle writes the payment row
	// the lock held.
	h.markRefundedIfFull(ctx, payment)
	// The refund is recorded: a top-up's credit follows it — nothing more
	// once the take-back above counted it, back if the provider answered
	// failed or canceled. A failure here leaves the refund recorded; the
	// caller's retry finds it and reconciles again.
	if err := reconcileTopupCredit(ctx, h, payment); err != nil {
		return nil, err
	}
	return resp, nil
}

// refundLockTimeout bounds a transaction that holds a row lock through a
// refund or a subscribe: each provider call is bounded at 20 s, and the lock
// is released when the result is recorded.
var refundLockTimeout = 60 * time.Second

// lockedWorkMargin is how long before refundLockTimeout the work under a row
// lock is cut off (see inLockedTx), so the transaction is always ended by the
// handler — never by the coordinator's timeout with the work still running.
var lockedWorkMargin = 10 * time.Second

// underRefundLock runs fn while the payment's row is locked
// (LockPaymentForRefund) — see inLockedTx.
func (h *PaymentServiceHandler) underRefundLock(ctx context.Context, paymentID string, fn func(ctx, txCtx context.Context, locked *pb.LockPaymentForRefundResp) (bool, error)) error {
	var locked *pb.LockPaymentForRefundResp
	return h.inLockedTx(ctx, func(txCtx context.Context) error {
		var err error
		locked, err = h.Query.LockPaymentForRefund(txCtx, &pb.LockPaymentForRefundReq{Id: paymentID})
		if err == nil && locked.GetId() == "" {
			err = notFound("payment not found")
		}
		return beforeAnyEffect(err) // the lock alone; the transaction is rolled back
	}, func(ctx, txCtx context.Context) (bool, error) {
		return fn(ctx, txCtx, locked)
	})
}

// inLockedTx runs fn inside a transaction that first takes a row lock
// (lock), and ends it — the lock with it — when fn returns.
//
// fn gets two contexts. ctx is the caller's, cut off lockedWorkMargin before
// the transaction's timeout: the provider calls and the writes that must
// stand on their own (a top-up's credit taken back) use it, and the work ends
// — the transaction with it, by this handler — before the coordinator could
// roll it back under a provider call still in flight and free the lock while
// what it guards is unrecorded. txCtx is the transaction's: the locked read,
// the reads that must see what the previous holder recorded, and the ONE
// record of the result (a Refund, a Subscription) use it.
//
// The record goes in the transaction because it names the locked row: its
// foreign key is checked with FOR KEY SHARE on that row, which the FOR UPDATE
// lock blocks for every other connection. Made on ctx it waited for this very
// lock — until the transaction timed out (60 s), after which the refund was
// unguarded and the commit failure only logged. In the transaction it is
// checked on the lock holder's own connection, lands at once, and is visible
// to the next holder the moment the lock passes, since both happen at the
// commit. Nothing written on ctx under the lock may touch the locked row or
// insert a child of it (another connection would wait on this lock).
//
// fn reports whether the transaction holds a write of its own (wrote). One
// that does is committed, and a failed or unknown commit is returned as
// Unavailable: what was done at the provider is then unrecorded, and the
// caller's retry under the same key finds it there and records it. One that
// does not is rolled back — an insert refused as a duplicate leaves the
// transaction aborted, and the answer fn found in another writer's row stands.
//
// Refused without a transaction client: an unlocked check lets two callers
// both pass it. ValidateConfig refuses such a bundle.
func (h *PaymentServiceHandler) inLockedTx(ctx context.Context, lock func(txCtx context.Context) error, fn func(ctx, txCtx context.Context) (wrote bool, err error)) error {
	if h.DistTx == nil {
		return status.Error(codes.Internal, "payment: no transaction client is wired; refused rather than run unguarded")
	}
	work, cancel := context.WithTimeout(ctx, refundLockTimeout-lockedWorkMargin)
	defer cancel()
	// READ COMMITTED, asked for rather than inherited: the guards read what
	// the previous lock holder committed after the lock is granted. Under the
	// connection's default — REPEATABLE READ when a project sets
	// default_transaction_isolation so — the snapshot is taken by the lock
	// statement BEFORE it waits, and the refunded sum would miss the refund
	// the previous holder recorded.
	tx, txCtx, err := distx.Begin(work, h.DistTx, &distxpb.BeginRequest{
		ConnectionName: h.Connection,
		TxTimeoutMs:    int32(refundLockTimeout / time.Millisecond),
		Isolation:      distxpb.Isolation_READ_COMMITTED,
	})
	if err != nil {
		return err
	}
	wrote := false
	err = lock(txCtx)
	if err == nil {
		wrote, err = fn(work, txCtx)
	}
	end := context.WithoutCancel(ctx)
	if err != nil || !wrote {
		if rerr := tx.Rollback(end); rerr != nil && err == nil {
			// Nothing of this call's is in it; the lock waits for the
			// transaction's timeout to pass.
			slog.Warn("payment: releasing a row lock failed", "err", rerr)
		}
		return err
	}
	if cerr := tx.Commit(end); cerr != nil {
		slog.Warn("payment: the record made under a row lock did not commit", "err", cerr)
		return status.Error(codes.Unavailable, "payment: the provider acted but its local record did not commit; retry with the same idempotency_key")
	}
	return nil
}

// refundAllowed refuses, from this plugin's own records and before any
// provider is asked, a refund the payment cannot carry:
//
//   - a payment that did not succeed (FAILED, CANCELED): FailedPrecondition;
//   - one whose local status does not say yet (REQUIRES_ACTION, PROCESSING:
//     its webhook has not arrived) is asked of the provider (GetPayment) and
//     goes ahead only when the provider reports it succeeded;
//   - an amount past what remains — the payment's amount less its PENDING and
//     SUCCEEDED refunds: InvalidArgument (base/refund-within-captured).
//
// It answers the amount to refund: amount, or for amount = 0 what remains
// (InvalidArgument when nothing does).
//
// A REFUNDED payment is judged by what remains: a refund that failed after
// the payment was settled refunded leaves the rest refundable. A payment held
// at AMOUNT_MISMATCH is judged by what it took (received_amount, in
// received_currency), not by what was asked; and one whose success webhook
// has not arrived is refused while the provider reports it took another amount
// (its hold is on the way).
//
// locked is the payment row read under the lock; the sum is read under it
// too, so a refund recorded by the refund before this one is counted.
func (h *PaymentServiceHandler) refundAllowed(ctx, txCtx context.Context, payment *pb.Payment, locked *pb.LockPaymentForRefundResp, amount int64) (int64, error) {
	took, currency := locked.GetAmount(), payment.GetCurrency()
	switch st := pb.Payment_Status(locked.GetStatus()); st {
	case pb.Payment_SUCCEEDED, pb.Payment_REFUNDED:
	case pb.Payment_AMOUNT_MISMATCH:
		took, currency = locked.GetReceivedAmount(), locked.GetReceivedCurrency()
		// Both columns are NULL-able (they describe only a mismatch; a NULL
		// amount reads as 0), so a row held at AMOUNT_MISMATCH without them
		// is a corrupt record, and judging a refund against no amount would
		// be a guess.
		if took <= 0 || currency == "" {
			return 0, status.Errorf(codes.FailedPrecondition, "payment %s is held at AMOUNT_MISMATCH but records no received amount; it cannot be refunded until it is reconciled", payment.GetId())
		}
	case pb.Payment_FAILED, pb.Payment_CANCELED:
		return 0, status.Errorf(codes.FailedPrecondition, "payment %s did not succeed (%s); there is nothing to refund", payment.GetId(), st)
	default:
		obj, err := h.Backend.GetPayment(ctx, payment.GetProviderPaymentId())
		if err != nil {
			return 0, providerFailure(ctx, err)
		}
		if obj.Status != "succeeded" {
			return 0, status.Errorf(codes.FailedPrecondition, "payment %s has not succeeded at the provider (%s); it cannot be refunded yet", payment.GetId(), obj.Status)
		}
		// A success nobody can check is not trusted, as on the webhook path
		// (holdAmountMismatch): without what it took, it could have taken
		// another amount, and the refund would be judged against a guess.
		if obj.Received.Currency == "" {
			return 0, status.Errorf(codes.FailedPrecondition, "payment %s: the provider reported no received amount; it cannot be refunded until its webhook has arrived", payment.GetId())
		}
		if r := obj.Received; !strings.EqualFold(r.Currency, currency) || r.Amount != took {
			return 0, status.Errorf(codes.FailedPrecondition, "payment %s took %s %s at the provider, not the %s %s asked; it is being held — retry once its webhook has arrived",
				payment.GetId(), fmtAmount(r.Amount), r.Currency, fmtAmount(took), currency)
		}
	}
	// The refund is made in the currency of the payment as read before the
	// lock; a payment held in the meantime may have taken another one.
	if !strings.EqualFold(currency, refundCurrency(payment)) {
		return 0, status.Errorf(codes.FailedPrecondition, "payment %s changed while the refund waited; retry", payment.GetId())
	}
	sum, err := h.Query.SumRefundsForPayment(txCtx, &pb.SumRefundsForPaymentReq{PaymentId: payment.GetId()})
	if err != nil {
		return 0, err
	}
	remaining, ok := subAmounts(took, sum.GetTotal())
	if !ok {
		return 0, errAmountOverflow("the refunded total of payment " + payment.GetId())
	}
	if amount == 0 {
		if remaining <= 0 {
			return 0, status.Errorf(codes.InvalidArgument, "nothing remains to refund of payment %s: %s %s refunded already",
				payment.GetId(), fmtAmount(took), currency)
		}
		return remaining, nil
	}
	if remaining < amount {
		if remaining < 0 {
			remaining = 0
		}
		return 0, status.Errorf(codes.InvalidArgument, "a refund of %s exceeds what remains of payment %s: %s of %s %s",
			fmtAmount(amount), payment.GetId(), fmtAmount(remaining), fmtAmount(took), currency)
	}
	return amount, nil
}

// restOf answers a refund of "what remains" (amount = 0) whose key already
// names a refund of got — the recorded row prior, or one the provider made
// under the key (prior is then its local row, when the webhook recorded one):
// got, when that refund and every OTHER refund that counts make up what the
// payment took — with it, nothing remains, which is what the request asks
// for; otherwise an amount no refund has, so the request is refused
// (sameRefund, the provider check), since the key then names a refund that
// left something unrefunded.
func (h *PaymentServiceHandler) restOf(ctx context.Context, payment *pb.Payment, got int64, prior *pb.Refund) (int64, error) {
	sum, err := h.Query.SumRefundsForPayment(ctx, &pb.SumRefundsForPaymentReq{PaymentId: payment.GetId()})
	if err != nil {
		return 0, err
	}
	others := sum.GetTotal()
	if prior != nil && refundCounts(prior.GetStatus()) {
		others -= prior.GetAmount()
	}
	basis, _ := refundBasis(payment)
	if was, ok := subAmounts(basis, others); ok && was == got {
		return got, nil
	}
	return -1, nil
}

// refundBasis is what a refund of p can return at most, and in which
// currency: what was asked, or for a payment held at AMOUNT_MISMATCH what it
// actually took.
func refundBasis(p *pb.Payment) (amount int64, currency string) {
	if p.GetStatus() == pb.Payment_AMOUNT_MISMATCH && p.GetReceivedCurrency() != "" {
		return p.GetReceivedAmount(), p.GetReceivedCurrency()
	}
	return p.GetAmount(), p.GetCurrency()
}

// refundCurrency is the currency a refund of p is made and recorded in.
func refundCurrency(p *pb.Payment) string {
	_, c := refundBasis(p)
	return c
}

// recordOwnRefund records a refund this call made (or found at the provider
// under its key). fresh is false when the answer is a row another writer
// recorded first — its follow-ups are that writer's.
//
// The row is inserted on writeCtx — the transaction holding the payment's row
// lock when there is one (see inLockedTx), ctx otherwise; everything read or
// written after a refused insert uses ctx, since a refused statement may have
// ended the transaction's usefulness.
func (h *PaymentServiceHandler) recordOwnRefund(ctx, writeCtx context.Context, payment *pb.Payment, res backend.RefundResult, amount int64, storedKey string) (resp *pb.RefundPaymentResp, fresh bool, err error) {
	// The provider's answer is recorded, not assumed: a refund can be pending
	// (and fail later), or fail at once. Only pending and succeeded refunds
	// count toward REFUNDED (SumRefundsForPayment).
	outcome := mapRefundStatus(res.Status)
	created, err := h.Mutation.CreateRefund(writeCtx, &pb.CreateRefundReq{
		PaymentId:        payment.GetId(),
		ProviderRefundId: res.ProviderRefundID,
		Amount:           amount,
		Currency:         refundCurrency(payment),
		IdempotencyKey:   storedKey,
		Status:           int32(outcome),
	})
	if err != nil {
		// A concurrent call with the same key recorded it first: its refund
		// is the answer only when it is the refund this request asks for.
		if constraintCode(err) == codeUniqueViolation {
			if prior, gerr := h.refundByKey(ctx, storedKey); gerr == nil && prior != nil {
				resp, err := sameRefund(prior, payment, amount)
				return resp, false, err
			}
		}
		// A retried refund (same key) gets the same provider refund
		// replayed, and its local row already exists: that row is the
		// answer. Only when it belongs to THIS payment.
		if constraintCode(err) == codeUniqueViolation {
			// It may also be the refund webhook's row: the provider's event can
			// outrun this insert, and the webhook records the refund it finds.
			r, gerr := h.Query.GetRefundByProviderId(ctx, &pb.GetRefundByProviderIdReq{ProviderRefundId: res.ProviderRefundID})
			if gerr != nil && !absent(gerr) {
				return nil, false, gerr
			}
			if r.GetRefund() != nil && r.GetRefund().GetPaymentId() == payment.GetId() {
				if err := h.stampRefundKey(ctx, r.GetRefund().GetId(), storedKey); err != nil {
					return nil, false, err
				}
				return &pb.RefundPaymentResp{Refund: r.GetRefund()}, false, nil
			}
			return nil, false, status.Error(codes.AlreadyExists, "idempotency_key already used for a different refund")
		}
		return nil, false, err
	}
	return &pb.RefundPaymentResp{Refund: created.GetRefund()}, true, nil
}

// mapRefundStatus maps the provider's refund status onto Refund.Status.
// requires_action, an empty status and any status this version does not know
// are PENDING: not done, and not failed either — the refund webhooks settle it
// once the provider reports an outcome.
func mapRefundStatus(providerStatus string) pb.Refund_Status {
	switch providerStatus {
	case "succeeded":
		return pb.Refund_SUCCEEDED
	case "failed":
		return pb.Refund_FAILED
	case "canceled":
		return pb.Refund_CANCELED
	default:
		return pb.Refund_PENDING
	}
}

// refundCounts reports whether a refund in this state counts toward the
// payment's refunded total: pending and succeeded do — the provider holds the
// money for them and counts them against what is left to refund — failed and
// canceled returned nothing. Rows an earlier version wrote read SUCCEEDED.
func refundCounts(st pb.Refund_Status) bool {
	return st != pb.Refund_FAILED && st != pb.Refund_CANCELED
}

// reconcileTopupCredit brings the credit of the top-up paid by payment to
// what the payment's refunds and lost disputes leave of it (see settleTopup in
// handlers/prepaid.go, which installs it). Called after every change to them;
// idempotent. Base no-op: top-ups exist only under `prepaid`.
var reconcileTopupCredit = func(ctx context.Context, h *PaymentServiceHandler, payment *pb.Payment) error {
	return nil
}

// lostDisputeTotal is what payment lost to disputes, part of a top-up's
// reconciliation target. Base 0: disputes are recorded only by
// handlers/webhook_stripe.go, which installs the real one.
var lostDisputeTotal = func(ctx context.Context, h *PaymentServiceHandler, payment *pb.Payment) (int64, error) {
	return 0, nil
}

// markRefundedIfFull moves a payment to REFUNDED once its recorded refunds
// reach its amount. Best effort: the refund itself is done and recorded, and
// the provider's charge.refunded webhook settles the status if this misses
// (a failed read, or partial refunds completing the amount concurrently).
func (h *PaymentServiceHandler) markRefundedIfFull(ctx context.Context, payment *pb.Payment) {
	if payment.GetStatus() != pb.Payment_SUCCEEDED {
		return // the mutation's own guard: only SUCCEEDED moves to REFUNDED
	}
	sum, err := h.Query.SumRefundsForPayment(ctx, &pb.SumRefundsForPaymentReq{PaymentId: payment.GetId()})
	if err != nil || sum.GetTotal() < payment.GetAmount() {
		return
	}
	if _, err := h.Mutation.MarkPaymentRefunded(ctx, &pb.MarkPaymentRefundedReq{ProviderPaymentId: payment.GetProviderPaymentId()}); err != nil {
		return
	}
	// A refund failure the webhook recorded meanwhile found nothing to
	// reverse; read the rows again now that REFUNDED has landed (see the
	// webhook's settleRefundedStatus).
	sum, err = h.Query.SumRefundsForPayment(ctx, &pb.SumRefundsForPaymentReq{PaymentId: payment.GetId()})
	if err == nil && sum.GetTotal() < payment.GetAmount() {
		_, _ = h.Mutation.MarkPaymentRefundReversed(ctx, &pb.MarkPaymentRefundReversedReq{ProviderPaymentId: payment.GetProviderPaymentId()})
	}
}

// takeBackRefundedCredit removes the credit a refunded top-up granted,
// before the money goes back. Base no-op; handlers/prepaid.go installs the
// real one, since the top-up records exist only under `prepaid`. The undo it
// returns gives the credit back; nil when nothing was taken.
var takeBackRefundedCredit = func(ctx context.Context, h *PaymentServiceHandler, payment *pb.Payment, amount int64, idem string) (undo func() error, err error) {
	return nil, nil
}

// stampRefundKey records the kept key on a refund row the key lookup could
// not find — one an earlier version wrote with no key, found here because the
// provider replayed it. Unstamped, the row stays invisible to the lookup, and
// a retry after the provider forgets the key (a day) refunds a second time.
//
// A row that already holds a key keeps it (the guard refuses; nothing to
// do). A key another row already holds names a different refund: refused as
// AlreadyExists, like every other key collision here. Any other failure
// surfaces — the caller's retry is a provider replay that stamps again.
func (h *PaymentServiceHandler) stampRefundKey(ctx context.Context, refundID, storedKey string) error {
	_, err := h.Mutation.SetRefundIdempotencyKey(ctx, &pb.SetRefundIdempotencyKeyReq{Id: refundID, IdempotencyKey: storedKey})
	switch {
	case err == nil, guardRefused(err):
		return nil
	case constraintCode(err) == codeUniqueViolation:
		return status.Error(codes.AlreadyExists, "idempotency_key already used for a different refund")
	}
	return err
}

// refundKey is the stored Refund.idempotency_key for a caller's refund key.
// Its scope is the caller's key alone — the scope the provider gives the key
// it is sent (see RefundPayment) — so a key reused on another payment is
// found here and refused, not only when the provider still remembers it.
func refundKey(callerKey string) string {
	return scopedKey("refund", callerKey)
}

// sameRefund answers a request whose key already names a recorded refund:
// that refund, when it is the one the request asks for (same payment, same
// amount by value — for "what remains", the amount restOf resolved); otherwise a
// refusal. Returning it regardless (as the lookup used to) answered a retry
// for 6 under the key of a refund of 4 with the refund of 4 and no error —
// the caller believed 6 had gone back.
func sameRefund(prior *pb.Refund, payment *pb.Payment, amount int64) (*pb.RefundPaymentResp, error) {
	if prior.GetPaymentId() != payment.GetId() {
		return nil, invalidArg("idempotency_key already used for a refund of another payment (a refund key must be unique per refund, across all payments)")
	}
	if prior.GetAmount() != amount {
		return nil, status.Error(codes.AlreadyExists, "idempotency_key already used for a different refund")
	}
	return &pb.RefundPaymentResp{Refund: prior}, nil
}

// refundByKey returns the refund a stored key already produced, or nil.
func (h *PaymentServiceHandler) refundByKey(ctx context.Context, storedKey string) (*pb.Refund, error) {
	got, err := h.Query.GetRefundByIdempotencyKey(ctx, &pb.GetRefundByIdempotencyKeyReq{IdempotencyKey: storedKey})
	if err != nil && !absent(err) {
		return nil, err
	}
	return got.GetRefund(), nil
}

// paymentByProviderID is the local payment for a provider id, nil when there
// is none. Here (always staged): the webhook and the prepaid hooks read it.
func (h *PaymentServiceHandler) paymentByProviderID(ctx context.Context, providerPaymentID string) (*pb.Payment, error) {
	got, err := h.Query.GetPaymentByProviderId(ctx, &pb.GetPaymentByProviderIdReq{ProviderPaymentId: providerPaymentID})
	if err != nil && !absent(err) {
		return nil, err
	}
	return got.GetPayment(), nil
}

// resolveCustomer returns the principal's Customer row, creating it (and
// the provider customer object) on first charge.
func (h *PaymentServiceHandler) resolveCustomer(ctx context.Context, userID string) (*pb.Customer, error) {
	got, err := h.Query.GetCustomerByUserId(ctx, &pb.GetCustomerByUserIdReq{UserId: userID})
	if err != nil && !absent(err) {
		return nil, err
	}
	if got.GetCustomer() != nil {
		return got.GetCustomer(), nil
	}
	return h.createCustomer(ctx, userID, "")
}

// mapInitialStatus maps the provider's payment status string onto the
// local Payment.Status enum at intent time. Unknown → REQUIRES_ACTION
// (safe default: the webhook will reconcile the terminal state).
func mapInitialStatus(providerStatus string) pb.Payment_Status {
	switch providerStatus {
	case "succeeded":
		return pb.Payment_SUCCEEDED
	case "processing":
		return pb.Payment_PROCESSING
	case "canceled":
		return pb.Payment_CANCELED
	default:
		return pb.Payment_REQUIRES_ACTION
	}
}

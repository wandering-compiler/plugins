// Package handlers is the agent plugin's gRPC surface.
//
// It is thin on purpose: it translates the wire contract into the `lib/llm`
// call and back, and holds nothing. Everything worth explaining about the model
// call itself lives in `lib/llm`, and everything about whose conversation this
// is lives in the caller.
package handlers

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"math"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/agent/gen/pb"
	"github.com/wandering-compiler/plugins/agent/lib/llm"
)

// AgentServiceHandler serves one model call per request.
type AgentServiceHandler struct {
	pb.UnimplementedAgentServiceServer

	// Client is the non-streaming model seam. Never nil after RegisterPlugin.
	Client llm.Completer

	// StreamClient is the streaming half. Separate field because the two are
	// separate interfaces — a deployment could satisfy one and not the other,
	// and CompleteStream says so rather than panicking.
	StreamClient llm.StreamCompleter

	// Usage records what each call spent. Never nil after RegisterPlugin —
	// an activation without `usage_persistence` gets a no-op, so the call
	// sites need no feature check of their own. That is the point of a sink
	// rather than an `if`: recording is unconditional here, and whether it
	// lands anywhere is settled once, at wiring time.
	Usage UsageSink

	// Limits refuses a call whose scope is over its cap. Never nil after
	// RegisterPlugin — an activation without `usage_persistence`, and a scope
	// with no limit set, both get an implementation that allows. Same reason
	// as Usage: the call site asks unconditionally.
	Limits Limiter

	// DefaultModel and DefaultMaxTokens fill in what a request leaves empty.
	// Both come from the deployment, so a project can standardise its model
	// without every caller repeating it.
	DefaultModel     string
	DefaultMaxTokens int64

	// FinalText cleans the final text of every answer (FinalTextFilters):
	// the activation's `final_text_*` filters. The zero value filters
	// nothing.
	FinalText FinalTextFilters
}

// Complete runs one model call.
func (h *AgentServiceHandler) Complete(ctx context.Context, req *pb.CompleteReq) (*pb.CompleteResp, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "agent: empty request")
	}
	clean, err := h.FinalText.run(req.GetFinalText())
	if err != nil {
		return nil, err
	}
	if err := checkAttachments(req.GetMessages(), true); err != nil {
		return nil, err
	}

	if err := h.admitSpend(ctx, req.GetUsageScope(), req.GetUsageLabels()); err != nil {
		return nil, err
	}

	m := h.modelFor(req)

	// A caller whose context has already ended gets its own code back and no
	// usage row: no request can leave, so there is no call to bill. Asking the
	// SDK and reading its failure recorded a FAILED, unmeasured row — "this
	// happened and its cost is unknown" — for a call whose cost is known to be
	// zero, where RunAgent writes no row for the same ending.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, status.FromContextError(ctxErr).Err()
	}

	if err := llm.CheckFallbacks(m); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// The model, then its fallbacks: the next one is tried when the PROVIDER
	// failed (llm.Fallbackable). Every attempt is a call, recorded under its
	// own model below.
	attempts := m.Attempts()
	var out *llm.Completion
	var startedAt time.Time
	for i, a := range attempts {
		m = a
		startedAt = time.Now()
		out, err = llm.Complete(ctx, h.Client, m, req.GetInstructions(), messagesFrom(req.GetMessages()))
		if err == nil || i+1 == len(attempts) || !llm.Fallbackable(ctx, err) {
			break
		}
		h.recordUsage(req, m.ID, spentOn(out, err), OutcomeFailed, startedAt)
		log.Printf("agent: model call failed (model %q), trying fallback %q: %s", m.ID, attempts[i+1].ID, llm.ProviderLogLine(err))
	}
	if err != nil {
		// Recorded even though the call failed: a refused or timed-out
		// completion can still have spent tokens at the provider, and a bill
		// that drops them is wrong in the direction nobody checks. The token
		// counts are whatever the provider managed to report — usually
		// nothing, which is what `measured` is for.
		// A request the LLM layer refused BEFORE calling the provider is not a
		// failed call: no tokens were spent and nothing was unavailable.
		// Recording one invents spend, and `Unavailable` sends the caller to the
		// provider's status page for what is an invalid argument.
		if llm.IsPreflight(err) {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		h.recordUsage(req, m.ID, spentOn(out, err), OutcomeFailed, startedAt)
		// The caller hanging up, or its own deadline passing, is not the
		// model failing: answered with the caller's own Canceled or
		// DeadlineExceeded and not logged, as CompleteStream and RunAgent do
		// (callerLeft). This path alone said Unavailable and blamed the
		// provider in the log, so a caller retrying on Unavailable retried
		// its own timeout. Still recorded above: what the provider produced
		// before the hang-up was paid for.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		// The provider's own text is NOT forwarded whole: it renders the
		// deployment URL and, on some failures, fragments of the prompt, and
		// neither belongs in an answer travelling back to whoever asked.
		//
		// But this used to forward NOTHING, while the comment here claimed the
		// detail was in the bundle's logs. Nothing logged it. A one-field
		// regression then costs PAID runs against a live model to bisect,
		// because `the model call failed` names neither the field nor the
		// status: the first line an operator sees, saying nothing.
		//
		// So: the provider's own CLASSIFICATION goes to the caller, and the
		// classification PLUS the URL goes to the log.
		//
		// Not the whole error. The full text also carries the response BODY,
		// and llm.go records that it sometimes quotes the prompt — so `%v`
		// would put user input into a log that is shipped, aggregated and kept
		// far longer than the request. A justification that covers the URL
		// lets the body ride along.
		log.Printf("agent: model call failed (model %q): %s", m.ID, llm.ProviderLogLine(err))
		return nil, status.Error(codes.Unavailable, modelCallFailure(err))
	}
	h.recordUsage(req, m.ID, out, OutcomeOK, startedAt)

	return &pb.CompleteResp{
		Text:             clean.apply(ctx, out.Text, textOrigin{"Complete", m.ID, req.GetUsageScope(), req.GetUsageLabels()}),
		Status:           statusOf(out.Status),
		IncompleteReason: reasonOf(out.IncompleteReason),
		Usage:            usageOf(out.Usage),
	}, nil
}

// modelFor resolves the model from the request, falling back to the
// deployment's defaults for whatever it leaves empty.
func (h *AgentServiceHandler) modelFor(req *pb.CompleteReq) llm.Model {
	m := h.modelOfSpec(req)
	for _, f := range req.GetModel().GetFallbacks() {
		fb := h.modelOfSpec(&pb.CompleteReq{Model: f, ResponseFormat: req.GetResponseFormat()})
		// Kept as written, its own fallbacks included, so the LLM layer can
		// refuse a nested list instead of it being dropped here.
		for range f.GetFallbacks() {
			fb.Fallbacks = append(fb.Fallbacks, llm.Model{})
		}
		m.Fallbacks = append(m.Fallbacks, fb)
	}
	return m
}

// restartOf is a Restart as the wire carries it.
func restartOf(r *llm.Restart) *pb.Restart {
	return &pb.Restart{Attempt: int32(r.Attempt), Reason: r.Reason, Model: r.Model}
}

// modelOfSpec is the model one spec names, without its fallbacks.
func (h *AgentServiceHandler) modelOfSpec(req *pb.CompleteReq) llm.Model {
	m := llm.Model{ID: h.DefaultModel, MaxTokens: h.DefaultMaxTokens}
	// The response format is a property of the REQUEST, not of the model spec,
	// so it is read before the spec is. It used to be set below the early
	// return, which meant a caller who relied on the deployment's default model
	// — no ModelSpec at all — and asked for JSON_OBJECT got neither the
	// provider's enforcement nor the preflight that guards it: free text where
	// a JSON object was promised, and no error saying so.
	m.JSONObject = req.GetResponseFormat() == pb.ResponseFormat_RESPONSE_FORMAT_JSON_OBJECT
	spec := req.GetModel()
	if spec == nil {
		return m
	}
	if spec.GetId() != "" {
		m.ID = spec.GetId()
	}
	// Non-zero is the caller speaking, including a NEGATIVE value, which is how
	// "no cap" is said. Only zero falls through to the deployment default.
	if spec.GetMaxTokens() != 0 {
		m.MaxTokens = int64(spec.GetMaxTokens())
	}
	m.Effort = effortName(spec.GetEffort())
	if spec.Temperature != nil {
		t := spec.GetTemperature()
		m.Temperature = &t
	}
	return m
}

func usageOf(u llm.Usage) *pb.ModelUsage {
	return &pb.ModelUsage{
		Model:             u.Model,
		Measured:          u.Measured,
		InputTokens:       saturate32(u.InputTokens),
		OutputTokens:      saturate32(u.OutputTokens),
		TotalTokens:       saturate32(u.TotalTokens),
		CachedInputTokens: saturate32(u.CachedInputTokens),
		ReasoningTokens:   saturate32(u.ReasoningTokens),
	}
}

// saturate32 narrows a 64-bit token count to the wire's int32 by clamping at
// the bound instead of wrapping. A plain int32() conversion turned a run past
// 2^31 − 1 tokens into a negative or small number on the wire — a usage
// figure that undercounts by billions. Clamped, the answer is "at least this
// many", never wrong in the cheap direction; the persisted row keeps 64 bits.
func saturate32(n int64) int32 {
	switch {
	case n > math.MaxInt32:
		return math.MaxInt32
	case n < math.MinInt32:
		return math.MinInt32
	}
	return int32(n)
}

func messagesFrom(in []*pb.Message) []llm.Message {
	out := make([]llm.Message, 0, len(in))
	for _, msg := range in {
		m := llm.Message{
			Assistant: msg.GetRole() == pb.Role_ROLE_ASSISTANT,
			Text:      msg.GetText(),
		}
		for _, img := range msg.GetImages() {
			m.Images = append(m.Images, llm.Image{
				Data:      img.GetData(),
				MediaType: img.GetMediaType(),
				URL:       img.GetUrl(),
				Detail:    map[pb.ImageDetail]string{pb.ImageDetail_IMAGE_DETAIL_LOW: "low", pb.ImageDetail_IMAGE_DETAIL_HIGH: "high"}[img.GetDetail()],
			})
		}
		for j, doc := range msg.GetDocuments() {
			m.Documents = append(m.Documents, llm.Document{
				Data:     doc.GetData(),
				Filename: documentName(doc.GetFilename(), j),
			})
		}
		out = append(out, m)
	}
	return out
}

// Image limits: what one message may show the model.
const (
	maxImagesPerMessage = 50
	maxImageBytes       = 20 << 20
)

// imageTypes are the formats a vision model reads.
var imageTypes = map[string]bool{"image/jpeg": true, "image/png": true, "image/webp": true, "image/gif": true}

// Document limits: what one message may give the model, and what one request
// may carry in images and documents together.
const (
	maxDocumentsPerMessage = 50
	maxDocumentBytes       = 20 << 20
	maxAttachmentBytes     = 50 << 20
)

// checkAttachments refuses the images and documents a call cannot carry
// (checkImages, checkDocuments), and a request whose attached bytes together
// pass maxAttachmentBytes.
func checkAttachments(msgs []*pb.Message, allowed bool) error {
	if err := checkImages(msgs, allowed); err != nil {
		return err
	}
	if err := checkDocuments(msgs, allowed); err != nil {
		return err
	}
	total := 0
	for _, msg := range msgs {
		for _, img := range msg.GetImages() {
			total += len(img.GetData())
		}
		for _, doc := range msg.GetDocuments() {
			total += len(doc.GetData())
		}
	}
	if total > maxAttachmentBytes {
		return status.Errorf(codes.InvalidArgument, "agent: the images and documents of one request are %d bytes, at most %d", total, maxAttachmentBytes)
	}
	return nil
}

// checkDocuments refuses documents a call cannot carry: on RunAgent at all,
// on an assistant message, empty or over the size, bytes that are not a PDF
// (whatever media_type says), a media_type other than application/pdf, too
// many in one message.
func checkDocuments(msgs []*pb.Message, allowed bool) error {
	for i, msg := range msgs {
		docs := msg.GetDocuments()
		if len(docs) == 0 {
			continue
		}
		where := fmt.Sprintf("agent: messages[%d]", i)
		switch {
		case !allowed:
			return status.Errorf(codes.InvalidArgument, "%s: RunAgent takes no documents — send them to Complete or CompleteStream", where)
		case msg.GetRole() != pb.Role_ROLE_USER:
			return status.Errorf(codes.InvalidArgument, "%s: only a user message carries documents", where)
		case len(docs) > maxDocumentsPerMessage:
			return status.Errorf(codes.InvalidArgument, "%s: %d documents, at most %d", where, len(docs), maxDocumentsPerMessage)
		}
		for j, doc := range docs {
			at := fmt.Sprintf("%s.documents[%d]", where, j)
			data := doc.GetData()
			switch {
			case len(data) == 0:
				return status.Errorf(codes.InvalidArgument, "%s: empty data", at)
			case len(data) > maxDocumentBytes:
				return status.Errorf(codes.InvalidArgument, "%s: %d bytes, at most %d", at, len(data), maxDocumentBytes)
			case doc.GetMediaType() != "" && doc.GetMediaType() != pdfType:
				return status.Errorf(codes.InvalidArgument, "%s: media_type %q — a document is a PDF (application/pdf, or empty)", at, doc.GetMediaType())
			case !isPDF(data):
				return status.Errorf(codes.InvalidArgument, "%s: the data is not a PDF (no %%PDF- header in its first 1024 bytes)", at)
			}
		}
	}
	return nil
}

// pdfType is the one media type a document is sent as.
const pdfType = "application/pdf"

// isPDF sniffs the bytes: a PDF's header (%PDF-) within its first 1024 bytes,
// where readers look for it.
func isPDF(data []byte) bool {
	head := data[:min(len(data), 1024)]
	return bytes.Contains(head, []byte("%PDF-"))
}

// documentName is the filename the model sees: the caller's without its
// path and control characters, at most 200 bytes, else document-<n>.pdf
// (n from 1).
func documentName(name string, j int) string {
	if k := strings.LastIndexAny(name, `/\`); k >= 0 {
		name = name[k+1:]
	}
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	for len(name) > 200 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	if name == "" || name == "." || name == ".." {
		return fmt.Sprintf("document-%d.pdf", j+1)
	}
	return name
}

// checkImages refuses images a call cannot carry: on RunAgent at all, on an
// assistant message, without data or url, data without a known media_type
// or over the size, a url that is not https, too many in one message.
func checkImages(msgs []*pb.Message, allowed bool) error {
	for i, msg := range msgs {
		imgs := msg.GetImages()
		if len(imgs) == 0 {
			continue
		}
		where := fmt.Sprintf("agent: messages[%d]", i)
		switch {
		case !allowed:
			return status.Errorf(codes.InvalidArgument, "%s: RunAgent takes no images — send them to Complete or CompleteStream", where)
		case msg.GetRole() != pb.Role_ROLE_USER:
			return status.Errorf(codes.InvalidArgument, "%s: only a user message carries images", where)
		case len(imgs) > maxImagesPerMessage:
			return status.Errorf(codes.InvalidArgument, "%s: %d images, at most %d", where, len(imgs), maxImagesPerMessage)
		}
		for j, img := range imgs {
			at := fmt.Sprintf("%s.images[%d]", where, j)
			switch src := img.GetSource().(type) {
			case *pb.Image_Data:
				if len(src.Data) == 0 {
					return status.Errorf(codes.InvalidArgument, "%s: empty data", at)
				}
				if len(src.Data) > maxImageBytes {
					return status.Errorf(codes.InvalidArgument, "%s: %d bytes, at most %d", at, len(src.Data), maxImageBytes)
				}
				if !imageTypes[img.GetMediaType()] {
					return status.Errorf(codes.InvalidArgument, "%s: media_type %q — image/jpeg, image/png, image/webp or image/gif", at, img.GetMediaType())
				}
			case *pb.Image_Url:
				u, err := url.Parse(src.Url)
				if err != nil || u.Scheme != "https" || u.Host == "" {
					return status.Errorf(codes.InvalidArgument, "%s: url must be an https URL the model provider can fetch", at)
				}
			default:
				return status.Errorf(codes.InvalidArgument, "%s: neither data nor url", at)
			}
		}
	}
	return nil
}

// effortName maps the enum onto the provider's vocabulary. UNSPECIFIED becomes
// the empty string rather than a guess: `lib/llm` then omits the field and the
// provider applies its own default, which is a decision nobody here has to own.
func effortName(e pb.Effort) string {
	switch e {
	case pb.Effort_EFFORT_NONE:
		return "none"
	case pb.Effort_EFFORT_LOW:
		return "low"
	case pb.Effort_EFFORT_MEDIUM:
		return "medium"
	case pb.Effort_EFFORT_HIGH:
		return "high"
	default:
		return ""
	}
}

// statusOf maps the provider's word onto the enum. An unrecognised status
// becomes UNSPECIFIED rather than COMPLETED: a value the provider invents must
// not arrive at the caller wearing the word "finished".
func statusOf(s string) pb.Status {
	switch s {
	case llm.StatusCompleted:
		return pb.Status_STATUS_COMPLETED
	case llm.StatusIncomplete:
		return pb.Status_STATUS_INCOMPLETE
	default:
		return pb.Status_STATUS_UNSPECIFIED
	}
}

func reasonOf(r string) pb.IncompleteReason {
	switch r {
	case llm.ReasonMaxOutputTokens:
		return pb.IncompleteReason_INCOMPLETE_REASON_MAX_OUTPUT_TOKENS
	case llm.ReasonContentFilter:
		return pb.IncompleteReason_INCOMPLETE_REASON_CONTENT_FILTER
	case llm.ReasonToolBudgetExhausted:
		return pb.IncompleteReason_INCOMPLETE_REASON_TOOL_BUDGET_EXHAUSTED
	default:
		return pb.IncompleteReason_INCOMPLETE_REASON_UNSPECIFIED
	}
}

// modelCallFailure renders the gRPC message for a failed model call.
//
// Names the provider's status, error type and — the one that matters — the
// REQUEST FIELD it objected to, so a caller reads the cause instead of
// bisecting for it. Falls back to the bare sentence when the failure is not
// the provider's (a timeout, a dial error), where there is no classification
// to quote and the log is the whole story.
func modelCallFailure(err error) string {
	if summary, ok := llm.ProviderFault(err); ok {
		return "agent: the model call failed — the provider said: " + summary +
			" (full detail is in the bundle's log)"
	}
	return "agent: the model call failed (detail is in the bundle's log)"
}

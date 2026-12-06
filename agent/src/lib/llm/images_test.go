package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// A user message's images travel after its text as input_image parts: the
// bytes as a data URL of their media type, a URL as given, the detail named.
// A message without images stays a plain string, as before.
func TestWire_ImagesTravelAsInputImageParts(t *testing.T) {
	p := newFakeProvider(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(w, http.StatusOK, answerResponse(`{"room":"kitchen"}`, "completed"))
	})
	_, err := Complete(context.Background(), p.client(t, 0), Model{ID: "gpt-4o", MaxTokens: 100}, "classify",
		[]Message{
			{Text: "earlier, no picture"},
			{Text: "which room?", Images: []Image{
				{Data: []byte{0xff, 0xd8, 0xff}, MediaType: "image/jpeg", Detail: "low"},
				{URL: "https://photos.example/1.webp", Detail: "high"},
				{URL: "https://photos.example/2.png"},
			}},
		})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	input, _ := p.requests()[0].Body["input"].([]any)
	if len(input) != 2 {
		t.Fatalf("%d input items, want 2", len(input))
	}
	if first, _ := input[0].(map[string]any); first["content"] != "earlier, no picture" {
		t.Errorf("a message without images changed shape: %v", first["content"])
	}
	parts, _ := input[1].(map[string]any)["content"].([]any)
	got, _ := json.Marshal(parts)
	want := `[{"text":"which room?","type":"input_text"},` +
		`{"detail":"low","image_url":"data:image/jpeg;base64,/9j/","type":"input_image"},` +
		`{"detail":"high","image_url":"https://photos.example/1.webp","type":"input_image"},` +
		`{"detail":"auto","image_url":"https://photos.example/2.png","type":"input_image"}]`
	if string(got) != want {
		t.Errorf("content on the wire:\n got %s\nwant %s", got, want)
	}
}

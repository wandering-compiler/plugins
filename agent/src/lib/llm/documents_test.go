package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// A user message's PDF documents travel after its images as input_file
// parts: the filename, and the bytes as a data URL of application/pdf. A
// message with documents and no images is a content list too.
func TestWire_DocumentsTravelAsInputFileParts(t *testing.T) {
	p := newFakeProvider(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(w, http.StatusOK, answerResponse(`{"fixation_ends":"2029-03-31"}`, "completed"))
	})
	_, err := Complete(context.Background(), p.client(t, 0), Model{ID: "gpt-4o", MaxTokens: 100}, "read the contract",
		[]Message{
			{Text: "when does the fixation end?", Images: []Image{{URL: "https://photos.example/p1.jpg"}},
				Documents: []Document{{Data: []byte("%PDF-1"), Filename: "contract.pdf"}}},
			{Text: "and this one?", Documents: []Document{{Data: []byte("%PDF-2"), Filename: "scan.pdf"}}},
		})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	input, _ := p.requests()[0].Body["input"].([]any)
	if len(input) != 2 {
		t.Fatalf("%d input items, want 2", len(input))
	}
	parts, _ := input[0].(map[string]any)["content"].([]any)
	got, _ := json.Marshal(parts)
	want := `[{"text":"when does the fixation end?","type":"input_text"},` +
		`{"detail":"auto","image_url":"https://photos.example/p1.jpg","type":"input_image"},` +
		`{"file_data":"data:application/pdf;base64,JVBERi0x","filename":"contract.pdf","type":"input_file"}]`
	if string(got) != want {
		t.Errorf("content on the wire:\n got %s\nwant %s", got, want)
	}
	parts, _ = input[1].(map[string]any)["content"].([]any)
	got, _ = json.Marshal(parts)
	want = `[{"text":"and this one?","type":"input_text"},` +
		`{"file_data":"data:application/pdf;base64,JVBERi0y","filename":"scan.pdf","type":"input_file"}]`
	if string(got) != want {
		t.Errorf("a message with documents alone on the wire:\n got %s\nwant %s", got, want)
	}
}

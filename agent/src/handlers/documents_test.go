package handlers

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/agent/gen/pb"
)

func TestCheckDocuments(t *testing.T) {
	pdf := []byte("%PDF-1.7\n%âãÏÓ\n1 0 obj")
	user := func(docs ...*pb.Document) []*pb.Message {
		return []*pb.Message{{Role: pb.Role_ROLE_USER, Text: "q", Documents: docs}}
	}
	ok := &pb.Document{Data: pdf, MediaType: "application/pdf", Filename: "contract.pdf"}
	// A header a little way in, as some scanners write it, is still a PDF.
	late := &pb.Document{Data: append([]byte("\r\n\r\n"), pdf...)}

	if err := checkAttachments(user(ok, late), true); err != nil {
		t.Fatalf("valid documents refused: %v", err)
	}
	if err := checkAttachments(user(), false); err != nil {
		t.Fatalf("RunAgent without documents refused: %v", err)
	}
	many := make([]*pb.Document, maxDocumentsPerMessage+1)
	for i := range many {
		many[i] = ok
	}
	big := append(append([]byte(nil), pdf...), make([]byte, maxDocumentBytes)...)
	// Three documents under the per-file limit pass the per-request one.
	under := append(append([]byte(nil), pdf...), make([]byte, maxDocumentBytes-len(pdf))...)
	for _, c := range []struct {
		name string
		msgs []*pb.Message
		run  bool
		want string
	}{
		{"on RunAgent", user(ok), true, "RunAgent takes no documents"},
		{"on an assistant message", []*pb.Message{{Role: pb.Role_ROLE_ASSISTANT, Documents: []*pb.Document{ok}}}, false, "only a user message"},
		{"too many", user(many...), false, "at most 50"},
		{"empty", user(&pb.Document{}), false, "empty data"},
		{"too large", user(&pb.Document{Data: big}), false, "at most"},
		{"not a PDF, whatever media_type says", user(&pb.Document{Data: []byte("\xff\xd8\xff a jpeg"), MediaType: "application/pdf"}), false, "not a PDF"},
		{"a media type other than PDF", user(&pb.Document{Data: pdf, MediaType: "text/plain"}), false, "media_type"},
		{"over the request's limit", user(&pb.Document{Data: under}, &pb.Document{Data: under}, &pb.Document{Data: under}), false, "of one request"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkAttachments(c.msgs, !c.run)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want INVALID_ARGUMENT containing %q", err, c.want)
			}
		})
	}
}

// The request's limit counts images and documents together.
func TestCheckAttachments_ImagesAndDocumentsShareTheRequestLimit(t *testing.T) {
	img := &pb.Image{Source: &pb.Image_Data{Data: make([]byte, maxImageBytes)}, MediaType: "image/png"}
	doc := &pb.Document{Data: append([]byte("%PDF-"), make([]byte, maxDocumentBytes-5)...)}
	msgs := []*pb.Message{{Role: pb.Role_ROLE_USER, Images: []*pb.Image{img, img}, Documents: []*pb.Document{doc}}}
	if err := checkAttachments(msgs, true); status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), "images and documents of one request") {
		t.Fatalf("got %v, want the request's limit", err)
	}
}

// The handler's mapping carries every document to the engine, with a
// filename the model can be shown.
func TestMessagesFrom_Documents(t *testing.T) {
	got := messagesFrom([]*pb.Message{{Role: pb.Role_ROLE_USER, Text: "q", Documents: []*pb.Document{
		{Data: []byte("%PDF-1"), Filename: "../../etc/contract.pdf"},
		{Data: []byte("%PDF-2")},
		{Data: []byte("%PDF-3"), Filename: "C:\\scans\\scan\x00.pdf"},
	}}})
	docs := got[0].Documents
	if len(docs) != 3 || string(docs[0].Data) != "%PDF-1" {
		t.Fatalf("mapped documents = %+v", docs)
	}
	for i, want := range []string{"contract.pdf", "document-2.pdf", "scan.pdf"} {
		if docs[i].Filename != want {
			t.Errorf("documents[%d].Filename = %q, want %q", i, docs[i].Filename, want)
		}
	}
}

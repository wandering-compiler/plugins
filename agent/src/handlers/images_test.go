package handlers

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/wandering-compiler/plugins/agent/gen/pb"
)

func TestCheckImages(t *testing.T) {
	user := func(imgs ...*pb.Image) []*pb.Message {
		return []*pb.Message{{Role: pb.Role_ROLE_USER, Text: "q", Images: imgs}}
	}
	jpeg := &pb.Image{Source: &pb.Image_Data{Data: []byte{1, 2, 3}}, MediaType: "image/jpeg"}
	https := &pb.Image{Source: &pb.Image_Url{Url: "https://photos.example/a.png"}}

	if err := checkImages(user(jpeg, https), true); err != nil {
		t.Fatalf("valid images refused: %v", err)
	}
	if err := checkImages(user(), false); err != nil {
		t.Fatalf("RunAgent without images refused: %v", err)
	}
	many := make([]*pb.Image, maxImagesPerMessage+1)
	for i := range many {
		many[i] = https
	}
	for _, c := range []struct {
		name string
		msgs []*pb.Message
		run  bool
		want string
	}{
		{"on RunAgent", user(jpeg), true, "RunAgent takes no images"},
		{"on an assistant message", []*pb.Message{{Role: pb.Role_ROLE_ASSISTANT, Images: []*pb.Image{jpeg}}}, false, "only a user message"},
		{"too many", user(many...), false, "at most 50"},
		{"no source", user(&pb.Image{}), false, "neither data nor url"},
		{"unknown media type", user(&pb.Image{Source: &pb.Image_Data{Data: []byte{1}}, MediaType: "image/tiff"}), false, "media_type"},
		{"too large", user(&pb.Image{Source: &pb.Image_Data{Data: make([]byte, maxImageBytes+1)}, MediaType: "image/png"}), false, "at most"},
		{"plain http url", user(&pb.Image{Source: &pb.Image_Url{Url: "http://photos.example/a.png"}}), false, "https"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkImages(c.msgs, !c.run)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want INVALID_ARGUMENT containing %q", err, c.want)
			}
		})
	}
}

// The handler's mapping carries every image to the engine with its detail.
func TestMessagesFrom_Images(t *testing.T) {
	got := messagesFrom([]*pb.Message{{Role: pb.Role_ROLE_USER, Text: "q", Images: []*pb.Image{
		{Source: &pb.Image_Data{Data: []byte{9}}, MediaType: "image/png", Detail: pb.ImageDetail_IMAGE_DETAIL_LOW},
		{Source: &pb.Image_Url{Url: "https://x.example/a.jpg"}},
	}}})
	imgs := got[0].Images
	if len(imgs) != 2 || imgs[0].MediaType != "image/png" || imgs[0].Detail != "low" || imgs[1].URL != "https://x.example/a.jpg" || imgs[1].Detail != "" {
		t.Fatalf("mapped images = %+v", imgs)
	}
}

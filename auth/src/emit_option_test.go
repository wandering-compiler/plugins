package auth_test

import (
	"google.golang.org/protobuf/proto"

	w17pb "github.com/wandering-compiler/sdk/go/pb/w17"
)

// firstEmit is a method's (w17.event_emit), read the same way whichever SDK
// this plugin builds against: a single EmitConfig before w17 0.3, a repeated
// one from 0.3 (a method may then declare more than one emit). The plugin's
// methods declare one, so the first is the one.
func firstEmit(opts proto.Message) *w17pb.EmitConfig {
	switch v := proto.GetExtension(opts, w17pb.E_EventEmit).(type) {
	case *w17pb.EmitConfig:
		return v
	case []*w17pb.EmitConfig:
		if len(v) > 0 {
			return v[0]
		}
	}
	return nil
}

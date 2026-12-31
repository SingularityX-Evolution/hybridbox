package guest

import (
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"testing"
)

func TestCapsuleRejectMissingIdentity(t *testing.T) {
	r := Handle(t.Context(), Request{Action: "ready", Capsule: &protocol.CapsuleBinding{}})
	if r.Error != "capsule verification failed" || r.BootID != "" {
		t.Fatal("invalid capsule admitted")
	}
}

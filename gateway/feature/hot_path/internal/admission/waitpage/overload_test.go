package waitpage

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/admission"
)

// The errors of a shared address keep their answer in the waiting page path.
func TestWaitShareOnSharedAddressGetsTheWaitingPage(t *testing.T) {
	if ReasonOf(admission.ErrBodyWaitShareBusy, false) == "" {
		t.Fatal("no waiting page for a shared address")
	}
}

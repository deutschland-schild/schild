package impl

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

func TestAnswerBlockedAddress(t *testing.T) {
	blocked := netip.MustParseAddr("203.0.113.7")
	state := NewBlockedAddressesState()
	state.PutInForce([]blocked_addresses.BlockedAddress{{ID: "wb-1", Website: "shop.example", IP: blocked.String()}})
	r := httptest.NewRequest("GET", "/", nil)
	facts := hot_path.RequestFacts{Website: "shop.example", Client: blocked, Start: time.Now()}

	got := state.AnswerBlockedAddress(r, facts)
	if got.Outcome != hot_path.Answered || !slices.Equal(got.Sources, []decisions.Source{decisions.NewSource("website_block", "wb-1")}) || !got.Incident.IsZero() || got.Endpoint {
		t.Fatalf("a blocked address: %+v", got)
	}
	w := httptest.NewRecorder()
	if status := got.Write(w, r); status != http.StatusForbidden || w.Code != status {
		t.Errorf("status %d, written %d, want 403", status, w.Code)
	}

	facts.Website = "blog.example"
	if n := testing.AllocsPerRun(100, func() {
		if state.AnswerBlockedAddress(r, facts).Outcome != hot_path.GoesOn {
			t.Fatal("the block holds for another website")
		}
	}); n != 0 {
		t.Errorf("%v allocations for a request that goes on", n)
	}
}

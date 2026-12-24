package for_hot_path

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// blocksOne is a block of one address on shop.example.
type blocksOne struct{ address netip.Addr }

func (b blocksOne) Match(website string, client netip.Addr, _ time.Time) []string {
	if website == "shop.example" && client == b.address {
		return []string{"website_block:wb-1"}
	}
	return nil
}

func TestBlockedAddressesStage(t *testing.T) {
	blocked := netip.MustParseAddr("203.0.113.7")
	stage := NewBlockedAddressesStage(blocksOne{blocked})
	r := httptest.NewRequest("GET", "/", nil)
	facts := hot_path.RequestFacts{Website: "shop.example", Client: blocked, Start: time.Now()}

	got := stage.Answer(r, facts)
	if got.Outcome != hot_path.Answered || !slices.Equal(got.Sources, []string{"website_block:wb-1"}) || got.Incident != "" || got.Endpoint {
		t.Fatalf("a blocked address: %+v", got)
	}
	w := httptest.NewRecorder()
	if status := got.Write(w, r); status != http.StatusForbidden || w.Code != status {
		t.Errorf("status %d, written %d, want 403", status, w.Code)
	}

	facts.Website = "blog.example"
	if n := testing.AllocsPerRun(100, func() {
		if stage.Answer(r, facts).Outcome != hot_path.GoesOn {
			t.Fatal("the block holds for another website")
		}
	}); n != 0 {
		t.Errorf("%v allocations for a request that goes on", n)
	}
}

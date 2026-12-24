package blocked_addresses

import (
	"net/http/httptest"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// In a build without the module every request goes on, and nobody is named as the reason.
func TestNoBlockedAddressesHasNothingToSay(t *testing.T) {
	r := httptest.NewRequest("POST", "https://shop.example/login?a=1", nil)
	result := NoBlockedAddresses.AnswerBlockedAddress(r, hot_path.RequestFacts{Website: "shop.example"})
	if result.Outcome != hot_path.GoesOn || result.Write != nil || result.Sources != nil {
		t.Errorf("%+v, want nothing", result)
	}
}

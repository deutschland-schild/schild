package allowlist

import (
	"net/netip"
	"testing"
	"time"
)

// In a build without the module no address is an own one.
func TestNoAllowlistHasNothingToSay(t *testing.T) {
	if got := NoAllowlist.Lookup(netip.MustParseAddr("192.0.2.7"), "shop.example", time.Now()); got != (OwnAddress{}) {
		t.Errorf("%+v, want no own address", got)
	}
}

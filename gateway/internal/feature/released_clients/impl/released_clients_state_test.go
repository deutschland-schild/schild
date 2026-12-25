package impl

import (
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// FEAT-02 finding 6: an incident folds a whole /64, so its unblock frees the /64.
func TestExceptionCoversTheIPv6Client(t *testing.T) {
	e := NewReleasedClientsState()
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	e.Add(netip.MustParseAddr("2001:db8:1:2::1"), []decisions.Source{decisions.CRS}, now.Add(time.Hour))
	if !e.Has(netip.MustParseAddr("2001:db8:1:2:ffff::9"), decisions.CRS, now) {
		t.Fatal("another address of the same /64 stayed blocked")
	}
	if e.Has(netip.MustParseAddr("2001:db8:1:3::1"), decisions.CRS, now) {
		t.Fatal("another /64 got through")
	}
	// Running (the agent API's "released" check) keys the client the same way:
	// an agent must not block an address of a /64 the operator released.
	if !e.Running(netip.MustParseAddr("2001:db8:1:2:ffff::9"), now) || !e.Running(netip.MustParseAddr("2001:db8:1:2::1"), now) {
		t.Fatal("a released /64 is not running for its addresses")
	}
	if e.Running(netip.MustParseAddr("2001:db8:1:3::1"), now) || e.Running(netip.MustParseAddr("2001:db8:1:2::1"), now.Add(2*time.Hour)) {
		t.Fatal("Running outside the /64 or after the expiry")
	}
	v4 := NewReleasedClientsState()
	v4.Add(netip.MustParseAddr("203.0.113.7"), []decisions.Source{decisions.CRS}, now.Add(time.Hour))
	if !v4.Has(netip.MustParseAddr("::ffff:203.0.113.7"), decisions.CRS, now) || v4.Has(netip.MustParseAddr("203.0.113.8"), decisions.CRS, now) {
		t.Fatal("IPv4 exception")
	}
	loaded := NewReleasedClientsState()
	loaded.ReplaceExceptions([]store.Exception{{IP: "2001:db8:1:2::1", Sources: []decisions.Source{decisions.CRS}, Expires: now.Add(time.Hour)}})
	if !loaded.Has(netip.MustParseAddr("2001:db8:1:2::2"), decisions.CRS, now) {
		t.Fatal("a stored exception does not cover the /64")
	}
}

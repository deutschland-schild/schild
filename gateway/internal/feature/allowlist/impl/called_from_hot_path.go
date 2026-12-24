package impl

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

// Lookup takes no lock and allocates nothing.
func (l *AllowlistState) Lookup(addr netip.Addr, website string, at time.Time) allowlist.OwnAddress {
	level, _, ofWebsite := l.MatchFor(addr, website, at)
	return allowlist.OwnAddress{Level: level, OfWebsite: ofWebsite}
}

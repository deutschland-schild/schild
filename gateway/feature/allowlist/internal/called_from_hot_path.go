package internal

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
)

// Lookup takes no lock and allocates nothing.
func (l *AllowlistState) Lookup(addr netip.Addr, website string, at time.Time) allowlist.OwnAddress {
	level, entry, ofWebsite := l.MatchFor(addr, website, at)
	return allowlist.OwnAddress{Level: level, OfWebsite: ofWebsite, Quiet: entry != nil && entry.Quiet && level == allow.BypassWAF}
}

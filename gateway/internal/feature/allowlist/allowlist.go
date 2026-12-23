package allowlist

import (
	"context"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// Allowlist is the module that knows the own addresses of the operator and of
// the websites. Without it no address is an own one.
type Allowlist interface {
	// Allowed returns the level of addr for a request to website, "" when it is
	// no own address. ofWebsite: it is one of the website alone, not of the
	// operator. Without a website only those of the operator count. The gate
	// asks for every request.
	Allowed(addr netip.Addr, website string, now time.Time) (level string, ofWebsite bool)
	// Overlaps reports whether an own address lies in p.
	Overlaps(p netip.Prefix, now time.Time) bool
}

// CountsConfigEntries is the module before it runs, for a command of the host.
type CountsConfigEntries interface {
	// CountConfigEntries is the number of own addresses in the config at configPath.
	// Those in schild.db are not among them.
	CountConfigEntries(configPath string) (int, error)
}

// The levels of an own address.
const (
	AllowNoBlock   = "no_block"   // checked and recorded, never blocked
	AllowBypassWAF = "bypass_waf" // not checked at all
)

// EditsAllowlist is the allowlist for those who change its entries in schild.db
// together with something else: the release of a client, the erasure of an
// address, the group of gateways.
type EditsAllowlist interface {
	Allowlist
	// NewEntry returns an entry for the own address ip with the level
	// AllowNoBlock, to be stored by the caller. ok is false when the allowlist
	// does not take it.
	NewEntry(ip netip.Addr, label, ttl string, now time.Time) (e *store.AllowEntry, ok bool)
	// Reload puts the entries in schild.db and the config in force.
	Reload(ctx context.Context) error
}

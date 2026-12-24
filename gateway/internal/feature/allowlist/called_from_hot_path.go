package allowlist

import (
	"net/netip"
	"time"
)

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// Allowed is that of Allowlist. It compares with entries in memory and resolves no
	// name.
	Allowed(addr netip.Addr, website string, now time.Time) (level string, ofWebsite bool)
}

package geo

import "net/netip"

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// Lookup must not wait, and asks no third party (ADR-0003).
	Lookup(addr netip.Addr) GeoInfo
}

package blocked_addresses

import (
	"net/netip"
	"time"
)

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// Match names the first block of website that covers client at that time, as the
	// sources of a decision have it ("website_block:<id>"); nil for none. The slice belongs
	// to the module: do not change it.
	Match(website string, client netip.Addr, at time.Time) (sources []string)
}

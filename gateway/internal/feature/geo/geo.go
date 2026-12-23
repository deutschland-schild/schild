package geo

import (
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Geo is the module that knows the country and the network of an address.
type Geo interface {
	// Lookup is asked for every request: it must not wait, and asks no third
	// party (ADR-0003).
	Lookup(addr netip.Addr) modules.GeoInfo
}

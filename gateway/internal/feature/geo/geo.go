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

// NoGeo knows nothing of any address. It stands for the module in a build without it.
var NoGeo Geo = noGeo{}

type noGeo struct{}

func (noGeo) Lookup(netip.Addr) modules.GeoInfo { return modules.UnknownGeo }

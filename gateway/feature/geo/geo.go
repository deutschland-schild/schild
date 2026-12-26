package geo

import (
	"net/netip"

	"github.com/deutschland-schild/schild/contract/netclass"
)

// Geo is the module that knows the country and the network of an address.
type Geo interface {
	// Lookup runs with every request: it must not wait, and asks no third party (ADR-0003).
	Lookup(addr netip.Addr) GeoInfo
}

// GeoInfo is what is known of an address (events.Geo without the JSON tags).
type GeoInfo struct {
	Country string // ISO 3166-1 alpha-2, "ZZ" when unknown
	City    string
	ASN     uint32
	ASOrg   string
	// NetClass is the kind of the network, "unknown" when unknown.
	NetClass netclass.Class
}

// UnknownGeo is an address nothing is known of. Without the module it is every
// address.
var UnknownGeo = GeoInfo{Country: "ZZ", NetClass: netclass.Unknown}

// NoGeo knows nothing of any address. It stands for the module in a build without it.
var NoGeo Geo = noGeo{}

type noGeo struct{}

func (noGeo) Lookup(netip.Addr) GeoInfo { return UnknownGeo }

var _ Geo = noGeo{}

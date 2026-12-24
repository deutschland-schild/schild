package geo

import "net/netip"

// Geo is the module that knows the country and the network of an address.
type Geo interface {
	Lookup(addr netip.Addr) GeoInfo
}

// GeoInfo is what is known of an address (events.Geo without the JSON tags).
type GeoInfo struct {
	Country  string
	City     string
	ASN      uint32
	ASOrg    string
	NetClass string
}

// UnknownGeo is an address nothing is known of. Without the module it is every
// address.
var UnknownGeo = GeoInfo{Country: "ZZ", NetClass: "unknown"}

// NoGeo knows nothing of any address. It stands for the module in a build without it.
var NoGeo Geo = noGeo{}

type noGeo struct{}

func (noGeo) Lookup(netip.Addr) GeoInfo { return UnknownGeo }

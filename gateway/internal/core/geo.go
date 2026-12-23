package core

import (
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// lookupGeo asks the geo module of the config that runs. Without one every
// address is unknown.
func (gw *Gateway) lookupGeo(ip netip.Addr) modules.GeoInfo {
	if g := gw.modules.Load().gate.Geo; g != nil {
		return g.Lookup(ip)
	}
	return modules.UnknownGeo
}

func (gw *Gateway) netClass(ip netip.Addr) string { return gw.lookupGeo(ip).NetClass }

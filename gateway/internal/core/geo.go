package core

import (
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// lookupGeo asks the geo module of the config that runs. Without one every
// address is unknown.
func (a *App) lookupGeo(ip netip.Addr) modules.GeoInfo {
	if g := a.modules.Load().gate.Geo; g != nil {
		return g.Lookup(ip)
	}
	return modules.UnknownGeo
}

func (a *App) netClass(ip netip.Addr) string { return a.lookupGeo(ip).NetClass }

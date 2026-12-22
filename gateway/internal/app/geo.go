package app

import (
	"net/netip"

	"github.com/deutschland-schild/schild/contract/events"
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

// geoOf looks up an address for the dashboard.
func (a *App) geoOf(ip netip.Addr) events.Geo {
	g := a.lookupGeo(ip)
	return events.Geo{Country: g.Country, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
}

// geoSource describes the geo database for the overview.
func (a *App) geoSource() modules.GeoSource {
	if g, ok := a.modules.Load().gate.Geo.(modules.HasGeoSource); ok {
		return g.SourceInfo()
	}
	return modules.GeoSource{}
}

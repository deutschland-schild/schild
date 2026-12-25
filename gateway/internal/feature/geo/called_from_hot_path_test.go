package geo

import (
	"net/netip"
	"testing"

	"github.com/deutschland-schild/schild/contract/netclass"
)

// In a build without the module no address has a country or a network.
func TestNoGeoHasNothingToSay(t *testing.T) {
	if got, want := NoGeo.Lookup(netip.MustParseAddr("192.0.2.7")), (GeoInfo{Country: "ZZ", NetClass: netclass.Unknown}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}

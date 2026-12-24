package for_hot_path

import (
	"net/netip"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

type oneCountry geo.GeoInfo

func (c oneCountry) Lookup(netip.Addr) geo.GeoInfo { return geo.GeoInfo(c) }

func TestGeoStageKnowsWhatGeoKnows(t *testing.T) {
	stage := NewGeoStage(oneCountry{Country: "DE", City: "Hamburg", ASN: 64496, ASOrg: "Example Telekom", NetClass: "residential"})
	want := hot_path.GeoFacts{Country: "DE", City: "Hamburg", ASN: 64496, ASOrg: "Example Telekom", NetClass: "residential"}
	if got := stage.Lookup(netip.MustParseAddr("192.0.2.7")); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// An address that the database does not know reads as one in a build without the module.
func TestUnknownGeoIsTheSame(t *testing.T) {
	if got := NewGeoStage(geo.NoGeo).Lookup(netip.MustParseAddr("192.0.2.7")); got != hot_path.UnknownGeoFacts {
		t.Errorf("%+v, want %+v", got, hot_path.UnknownGeoFacts)
	}
}

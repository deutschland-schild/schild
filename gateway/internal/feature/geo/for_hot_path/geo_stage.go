package for_hot_path

import (
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

type geoStage struct {
	geo geo.CalledFromHotPath
}

// NewGeoStage looks up the client of every request.
func NewGeoStage(geo geo.CalledFromHotPath) hot_path.GeoStage { return &geoStage{geo: geo} }

func (s *geoStage) Lookup(client netip.Addr) hot_path.GeoFacts {
	return hot_path.GeoFacts(s.geo.Lookup(client))
}

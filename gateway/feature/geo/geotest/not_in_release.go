//go:build !release

package geotest

import (
	"github.com/deutschland-schild/schild/gateway/feature/geo/impl"
)

// GeoFixtureEntries are the networks WriteGeoFixture writes. A test may set others for its time.
var GeoFixtureEntries = &impl.FixtureEntries

// GeoFixtureEntry is one network of them.
type GeoFixtureEntry = impl.FixtureEntry

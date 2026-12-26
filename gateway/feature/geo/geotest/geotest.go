// Package geotest is what the tests of others need of the geo lookup (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package geotest

import (
	"github.com/deutschland-schild/schild/gateway/feature/geo/impl"
)

// OpenGeoDatabase opens the country database at path, and asn.mmdb next to it.
func OpenGeoDatabase(path string) (*impl.GeoDatabase, error) {
	return impl.OpenGeoDatabase(path)
}

// WriteGeoFixture writes a tiny database with the networks of GeoFixtureEntries.
func WriteGeoFixture(path string) error {
	return impl.WriteFixture(path)
}

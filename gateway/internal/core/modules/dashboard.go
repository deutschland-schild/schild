package modules

import "time"

// What the overview of the dashboard and the modules it describes know of each
// other. The routes a module adds to it are in feature/dashboard.

// HasGeoSource is the module with the geo database the overview describes.
type HasGeoSource interface {
	SourceInfo() GeoSource
}

// GeoSource is the geo source for the dashboard overview (Overview.geo_db). It
// never contains the token. The zero value: no database, and none is
// downloaded.
type GeoSource struct {
	Provider       string    // schild.yaml geo.provider
	Loaded         bool      // a database is in use
	Source         string    // description of the database in use
	BuiltAt        time.Time // build date of the database (oldest of a set)
	Databases      []string  // downloaded databases in use; empty while the bundled one is used
	OptionalFields []string  // paid-tier fields the databases provide
	Downloads      bool      // provider downloads (ipinfo, maxmind)
	RefreshedAt    time.Time // last successful download (zero: none yet)
	LastError      string    // Overview.geo_db.last_error code of the last failed download
	LastErrorAt    time.Time
}

package geo

import "time"

// ProvidesDatabaseSource is the module schild.geo for the overview of the dashboard.
type ProvidesDatabaseSource interface {
	DatabaseSource() DatabaseSource
}

// DatabaseSource describes the database in use and the last download. It never contains
// the token. The zero value: no database, and none is downloaded.
type DatabaseSource struct {
	Provider       string    // geo.provider
	Loaded         bool      // a database is in use
	Source         string    // description of the database in use
	BuiltAt        time.Time // build date of the database (oldest of a set)
	Databases      []string  // downloaded databases in use; empty while the bundled one is used
	OptionalFields []string  // paid-tier fields the databases provide
	Downloads      bool      // provider downloads (ipinfo, maxmind)
	RefreshedAt    time.Time // last successful download (zero: none yet)
	LastError      string    // DownloadError... of the last failed download
	LastErrorAt    time.Time
}

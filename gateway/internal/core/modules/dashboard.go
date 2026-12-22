package modules

import (
	"context"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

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

// What the dashboard and the modules it changes something of know of each
// other. The routes a module adds lie in feature/dashboard.

// EditsAllowlist is the allowlist for those who change its entries in schild.db
// together with something else: the release of a client, the erasure of an
// address, the group of gateways.
type EditsAllowlist interface {
	Allowlist
	// NewEntry returns an entry for the own address ip with the level
	// AllowNoBlock, to be stored by the caller. ok is false when the allowlist
	// does not take it.
	NewEntry(ip netip.Addr, label, ttl string, now time.Time) (e *store.AllowEntry, ok bool)
	// Reload puts the entries in schild.db and schild.yaml in force.
	Reload(ctx context.Context) error
}

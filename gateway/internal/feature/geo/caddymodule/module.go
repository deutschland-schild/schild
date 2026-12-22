// Package caddymodule registers the geo database with Caddy, as schild.geo.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
)

func init() {
	caddy.RegisterModule(new(GeoServiceFactory))
}

// GeoServiceFactory is the Caddy module schild.geo. Caddy makes an empty one for every
// config, and Build makes the GeoService that runs.
type GeoServiceFactory struct {
	downloadDirectory string // the key in geoStates, "" before Build
}

// geoStates holds what outlives a reload, by download directory: two configs must not
// write into the same one at once. The database is opened anew with every config, which
// costs little.
var geoStates = caddy.NewUsagePool()

type pooledGeoState struct{ *impl.GeoState }

// CaddyModule gives the module its name in the config, schild.geo.
func (*GeoServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.geo", New: func() caddy.Module { return new(GeoServiceFactory) }}
}

func (m *GeoServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	cfg := c.Config().Geo
	directory := impl.DownloadDirectory(cfg)
	state, _, err := geoStates.LoadOrNew(directory, func() (caddy.Destructor, error) { return pooledGeoState{impl.NewGeoState()}, nil })
	if err != nil {
		return nil, err
	}
	m.downloadDirectory = directory
	return impl.NewGeoService(cfg, state.(pooledGeoState).GeoState, c.Log), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives the
// state back ends it.
func (m *GeoServiceFactory) Cleanup() error {
	if m.downloadDirectory == "" {
		return nil
	}
	_, err := geoStates.Delete(m.downloadDirectory)
	return err
}

// Destruct has nothing to close. A caddy.UsagePool takes only values that have it.
func (pooledGeoState) Destruct() error { return nil }

var (
	_ modules.SchildServiceFactory = (*GeoServiceFactory)(nil)
	_ caddy.CleanerUpper           = (*GeoServiceFactory)(nil)
)

// Package caddymodule registers the geo database with Caddy, as schild.geo.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
)

func init() {
	caddy.RegisterModule(new(GeoServiceFactory))
}

// GeoServiceFactory is the Caddy module schild.geo. Caddy makes an empty one for every
// config, and Build makes the GeoService that runs.
type GeoServiceFactory struct {
	store *store.Store // the key in geoStates, nil before Build
}

// geoStates holds one GeoState for each running gateway. A reload builds a new GeoService
// next to the old one: with the same key it finds the state of the old one. The key is
// the store, because it stays the same in a reload and every gateway has its own.
var geoStates = caddy.NewUsagePool()

// CaddyModule gives the module its name in the config, schild.geo.
func (*GeoServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.geo", New: func() caddy.Module { return new(GeoServiceFactory) }}
}

func (m *GeoServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, _ := geoStates.LoadOrStore(c.Store, impl.NewGeoState())
	m.store = c.Store
	return impl.NewGeoService(c.Config().Geo, state.(*impl.GeoState), c.Log), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives the
// state back ends it.
func (m *GeoServiceFactory) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := geoStates.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*GeoServiceFactory)(nil)
	_ caddy.CleanerUpper           = (*GeoServiceFactory)(nil)
)

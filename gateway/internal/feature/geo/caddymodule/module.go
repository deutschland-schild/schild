// Package caddymodule registers the geo database with Caddy, as schild.geo.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/for_preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

func init() {
	caddy.RegisterModule(new(GeoServiceFactory))
	command_line.Register(impl.GeoFixtureCommand)
}

var geoStates = state_pool.New[*impl.GeoState]()

// GeoServiceFactory is the Caddy module schild.geo. Caddy makes one for every config
// and fills in its settings, and Build makes the GeoService that runs.
type GeoServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.GeoConfig
}

// CaddyModule gives the module its name in the config, schild.geo.
func (*GeoServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.geo", New: func() caddy.Module { return new(GeoServiceFactory) }}
}

func (m *GeoServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *GeoServiceFactory) Validate() error { return m.Check() }

func (m *GeoServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewGeoService(m.GeoConfig, geoStates.Take(c, impl.NewGeoState), c.Log), nil
}

// PreflightChecks says in `schild preflight` which database is used.
func (*GeoServiceFactory) PreflightChecks() preflight.Checks {
	return for_preflight.Checks(impl.NewDatabaseOnHost)
}

var (
	_ preflight.HasPreflightChecks = (*GeoServiceFactory)(nil)
	_ modules.SchildServiceFactory = (*GeoServiceFactory)(nil)
	_ caddy.Provisioner            = (*GeoServiceFactory)(nil)
	_ caddy.Validator              = (*GeoServiceFactory)(nil)
)

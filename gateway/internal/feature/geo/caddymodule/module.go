// Package caddymodule registers the geo database with Caddy, as schild.geo.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
)

func init() {
	caddy.RegisterModule(new(GeoServiceFactory))
	command_line.Register(impl.GeoFixtureCommand)
}

var geoStates = state_pool.New[*impl.GeoState]()

// GeoServiceFactory is the Caddy module schild.geo. Caddy makes an empty one for every
// config, and Build makes the GeoService that runs.
type GeoServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.geo.
func (*GeoServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.geo", New: func() caddy.Module { return new(GeoServiceFactory) }}
}

func (*GeoServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewGeoService(c.Config().Geo, geoStates.Take(c, impl.NewGeoState), c.Log), nil
}

// PreflightLines says in `schild preflight` which database is used.
func (*GeoServiceFactory) PreflightLines(cfg *config.Site, getenv func(string) string) []string {
	return impl.PreflightLines(cfg.Geo, getenv)
}

var _ modules.HasPreflightLines = (*GeoServiceFactory)(nil)
var _ modules.SchildServiceFactory = (*GeoServiceFactory)(nil)

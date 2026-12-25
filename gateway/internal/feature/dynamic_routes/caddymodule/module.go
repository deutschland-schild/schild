// Package caddymodule registers the dynamic routes with Caddy, as schild.dynamic_routes.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/impl"
)

func init() {
	caddy.RegisterModule(new(DynamicRoutesServiceFactory))
}

// dynamicRoutesStates outlive a reload: a call that sets a route is in the middle of its
// work when the reload it makes ends its config.
var dynamicRoutesStates = state_pool.New[*impl.DynamicRoutesState]()

// DynamicRoutesServiceFactory is the Caddy module schild.dynamic_routes. Caddy makes an
// empty one for every config, and Build makes the DynamicRoutesService that runs.
type DynamicRoutesServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.dynamic_routes.
func (*DynamicRoutesServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.dynamic_routes", New: func() caddy.Module { return new(DynamicRoutesServiceFactory) }}
}

// SiteBlocks returns the added websites, so that a start or a reload serves them
// from its first moment.
func (*DynamicRoutesServiceFactory) SiteBlocks(dataDir string) (string, error) {
	return impl.CaddyfileOfStoredRoutes(dataDir)
}

func (*DynamicRoutesServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := dynamicRoutesStates.Take(c, func() *impl.DynamicRoutesState { return impl.NewDynamicRoutesState(c) })
	return impl.NewDynamicRoutesService(state), nil
}

var (
	_ modules.SchildServiceFactory = (*DynamicRoutesServiceFactory)(nil)
	_ modules.ProvidesSiteBlocks   = (*DynamicRoutesServiceFactory)(nil)
)

// Package caddymodule registers the dynamic routes with Caddy. A build that does
// not import it serves the websites of the Caddyfile only.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
)

func init() {
	caddy.RegisterModule(new(DynamicRoutesModule))
}

// pool holds the routes of each running gateway, by its database. They outlive a
// reload: a call that sets a route is in the middle of its work when the reload
// it makes ends its config (DynamicRoutesState).
var pool = state_pool.New[*dynamic_routes.DynamicRoutesState]()

type DynamicRoutesModule struct{}

// CaddyModule gives the module its name in the config, schild.dynamic_routes.
func (*DynamicRoutesModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.dynamic_routes", New: func() caddy.Module { return new(DynamicRoutesModule) }}
}

// Caddyfile returns the added websites, so that a start or a reload serves them
// from its first moment.
func (*DynamicRoutesModule) Caddyfile(dataDir string) (string, error) {
	return dynamic_routes.Caddyfile(dataDir)
}

// Build makes the routes module of one config. The routes themselves come from the
// config before.
func (*DynamicRoutesModule) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := pool.Take(c, func() *dynamic_routes.DynamicRoutesState { return dynamic_routes.NewDynamicRoutesState(c) })
	return dynamic_routes.NewService(state), nil
}

var (
	_ modules.SchildServiceFactory = (*DynamicRoutesModule)(nil)
	_ modules.HasCaddyfile         = (*DynamicRoutesModule)(nil)
)

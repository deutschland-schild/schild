// Package caddymodule registers the dynamic routes with Caddy. A build that does
// not import it serves the websites of the Caddyfile only.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
)

func init() {
	caddy.RegisterModule(new(DynamicRoutesModule))
}

// pool holds the routes of each running gateway, by its database. They outlive a
// reload: a call that sets a route is in the middle of its work when the reload
// it makes ends its config (DynamicRoutesState).
var pool = caddy.NewUsagePool()

type held struct {
	*dynamic_routes.DynamicRoutesState
}

// Destruct ends a load that is still planned, when no config uses the routes any
// more.
func (h held) Destruct() error {
	h.Close()
	return nil
}

type DynamicRoutesModule struct {
	store *store.Store // the key in pool, nil before Build
}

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
func (m *DynamicRoutesModule) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	r, _, err := pool.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		return held{dynamic_routes.NewDynamicRoutesState(c)}, nil
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return dynamic_routes.NewService(r.(held).DynamicRoutesState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the routes back ends them.
func (m *DynamicRoutesModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := pool.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*DynamicRoutesModule)(nil)
	_ modules.HasCaddyfile         = (*DynamicRoutesModule)(nil)
	_ caddy.CleanerUpper           = (*DynamicRoutesModule)(nil)
)

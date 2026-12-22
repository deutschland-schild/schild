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
// it makes ends its config (dynamic_routes.Routes).
var pool = caddy.NewUsagePool()

type held struct{ *dynamic_routes.Routes }

// Destruct implements caddy.Destructor.
func (h held) Destruct() error {
	h.Close()
	return nil
}

// DynamicRoutesModule is the Caddy module schild.dynamic_routes.
type DynamicRoutesModule struct {
	store *store.Store // the key in pool, nil before New
}

// CaddyModule implements caddy.Module.
func (*DynamicRoutesModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.dynamic_routes", New: func() caddy.Module { return new(DynamicRoutesModule) }}
}

// Caddyfile implements modules.HasCaddyfile.
func (*DynamicRoutesModule) Caddyfile(dataDir string) (string, error) {
	return dynamic_routes.Caddyfile(dataDir)
}

// New implements modules.Module.
func (m *DynamicRoutesModule) New(_ context.Context, c modules.Core) (modules.Running, error) {
	r, _, err := pool.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		return held{dynamic_routes.NewRoutes(c)}, nil
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return dynamic_routes.NewService(r.(held).Routes), nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *DynamicRoutesModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := pool.Delete(m.store)
	return err
}

var (
	_ modules.Module       = (*DynamicRoutesModule)(nil)
	_ modules.HasCaddyfile = (*DynamicRoutesModule)(nil)
	_ caddy.CleanerUpper   = (*DynamicRoutesModule)(nil)
)

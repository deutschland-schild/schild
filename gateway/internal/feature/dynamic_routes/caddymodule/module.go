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
	caddy.RegisterModule(new(Module))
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

// Module is the Caddy module schild.dynamic_routes.
type Module struct {
	store *store.Store // the key in pool, nil before New
}

// CaddyModule implements caddy.Module.
func (*Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.dynamic_routes", New: func() caddy.Module { return new(Module) }}
}

// Caddyfile implements modules.HasCaddyfile.
func (*Module) Caddyfile(dataDir string) (string, error) { return dynamic_routes.Caddyfile(dataDir) }

// New implements modules.Module.
func (m *Module) New(_ context.Context, c modules.Core) (modules.Running, error) {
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
func (m *Module) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := pool.Delete(m.store)
	return err
}

var (
	_ modules.Module       = (*Module)(nil)
	_ modules.HasCaddyfile = (*Module)(nil)
	_ caddy.CleanerUpper   = (*Module)(nil)
)

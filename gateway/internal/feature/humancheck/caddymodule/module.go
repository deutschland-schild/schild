// Package caddymodule registers the browser check with Caddy. A build that does
// not import it has no browser check and no Under Attack mode.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

func init() {
	caddy.RegisterModule(new(Module))
}

// gates holds the browser check of each running gateway, by its database: the
// keys and policies in force, the solutions already used and the counts. It
// outlives a reload, the rest of the module does not.
var gates = caddy.NewUsagePool()

type gate struct{ *humancheck.Gate }

// Destruct implements caddy.Destructor.
func (gate) Destruct() error { return nil }

// Module is the Caddy module schild.humancheck.
type Module struct {
	store *store.Store // the key in gates, nil before New
}

// CaddyModule implements caddy.Module.
func (*Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.humancheck", New: func() caddy.Module { return new(Module) }}
}

// New implements modules.Module.
func (m *Module) New(ctx context.Context, c modules.Core) (modules.Running, error) {
	g, _, err := gates.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		g, err := humancheck.Load(ctx, c)
		return gate{g}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return humancheck.NewService(c, g.(gate).Gate), nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *Module) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := gates.Delete(m.store)
	return err
}

var (
	_ modules.Module     = (*Module)(nil)
	_ caddy.CleanerUpper = (*Module)(nil)
)

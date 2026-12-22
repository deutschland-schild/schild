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
	caddy.RegisterModule(new(HumanCheckModule))
}

// gates holds the browser check of each running gateway, by its database: the
// keys and policies in force, the solutions already used and the counts. It
// outlives a reload, the rest of the module does not.
var gates = caddy.NewUsagePool()

type gate struct{ *humancheck.HumanCheckState }

// Destruct has nothing to close. A caddy.UsagePool takes only values that have it.
func (gate) Destruct() error { return nil }

type HumanCheckModule struct {
	store *store.Store // the key in gates, nil before Build
}

// CaddyModule gives the module its name in the config, schild.humancheck.
func (*HumanCheckModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.humancheck", New: func() caddy.Module { return new(HumanCheckModule) }}
}

// Build makes the browser check of one config. The keys, the policies in force and
// the solutions already used come from the config before.
func (m *HumanCheckModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	g, _, err := gates.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		g, err := humancheck.Load(ctx, c)
		return gate{g}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return humancheck.NewService(c, g.(gate).HumanCheckState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the keys and solutions back ends them.
func (m *HumanCheckModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := gates.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*HumanCheckModule)(nil)
	_ caddy.CleanerUpper           = (*HumanCheckModule)(nil)
)

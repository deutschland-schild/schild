// Package caddymodule registers the bot catalogue with Caddy. In a build that
// does not import it a client is what its User-Agent says: nobody knows which
// bot it names, and whether that is true.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
)

func init() {
	caddy.RegisterModule(new(BotsModule))
}

// learned holds what each running gateway learned over the network, by its
// database. It outlives a reload, the rest of the module does not.
var learned = caddy.NewUsagePool()

type memory struct{ *bots.BotsState }

// Destruct has nothing to close. A caddy.UsagePool takes only values that have it.
func (memory) Destruct() error { return nil }

type BotsModule struct {
	store *store.Store // the key in learned, nil before Build
}

// CaddyModule gives the module its name in the config, schild.bots.
func (*BotsModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.bots", New: func() caddy.Module { return new(BotsModule) }}
}

// Build makes the bot catalogue of one config. What was learned over the network
// comes from the config before.
func (m *BotsModule) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	l, _, err := learned.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		return memory{bots.NewBotsState(c.BotsNow)}, nil
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	s, err := bots.NewService(c.Config(), c.Sites, c.BotsNow, c.Log, l.(memory).BotsState)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// what was learned back ends it.
func (m *BotsModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := learned.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*BotsModule)(nil)
	_ caddy.CleanerUpper           = (*BotsModule)(nil)
	_ modules.Bots                 = (*bots.Service)(nil)
)

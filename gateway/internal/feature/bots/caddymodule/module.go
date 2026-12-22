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

type memory struct{ *bots.Learned }

// Destruct implements caddy.Destructor.
func (memory) Destruct() error { return nil }

// BotsModule is the Caddy module schild.bots.
type BotsModule struct {
	store *store.Store // the key in learned, nil before New
}

// CaddyModule implements caddy.Module.
func (*BotsModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.bots", New: func() caddy.Module { return new(BotsModule) }}
}

// New implements modules.Module.
func (m *BotsModule) New(_ context.Context, c modules.Core) (modules.Running, error) {
	l, _, err := learned.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		return memory{bots.NewLearned(c.BotsNow)}, nil
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	s, err := bots.NewService(c.Config(), c.Sites, c.BotsNow, c.Log, l.(memory).Learned)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *BotsModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := learned.Delete(m.store)
	return err
}

var (
	_ modules.Module     = (*BotsModule)(nil)
	_ caddy.CleanerUpper = (*BotsModule)(nil)
	_ modules.Bots       = (*bots.Service)(nil)
)

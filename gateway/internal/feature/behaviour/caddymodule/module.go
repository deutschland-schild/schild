// Package caddymodule registers the module schild.behaviour with Caddy: the
// behaviour rules, the rate limits and the blocks of clients. A build that does
// not import it starts only when schild.yaml switches all of them off.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
)

func init() {
	caddy.RegisterModule(new(BehaviourModule))
}

// states holds the blocks and counters of each running gateway, by its database.
var states = caddy.NewUsagePool()

type pooled struct{ *impl.BehaviourState }

// Destruct has nothing to close: the last config wrote what waited when it
// stopped.
func (pooled) Destruct() error { return nil }

type BehaviourModule struct {
	store *store.Store // the key in states, nil before Build
}

// CaddyModule gives the module its name in the config, schild.behaviour.
func (*BehaviourModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.behaviour", New: func() caddy.Module { return new(BehaviourModule) }}
}

// Build makes the rules of one config. The blocks and counters come from the
// config before.
func (m *BehaviourModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	s, _, err := states.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		return pooled{impl.Open(ctx, c)}, nil
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return impl.New(c, s.(pooled).BehaviourState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the state back ends it.
func (m *BehaviourModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := states.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*BehaviourModule)(nil)
	_ caddy.CleanerUpper           = (*BehaviourModule)(nil)
)

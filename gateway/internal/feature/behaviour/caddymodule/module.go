// Package caddymodule registers the module schild.behaviour with Caddy: the
// behaviour rules, the rate limits and the blocks of clients. A build that does
// not import it starts only when schild.yaml switches all of them off.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
)

func init() {
	caddy.RegisterModule(new(BehaviourModule))
}

// states holds the blocks and counters of each running gateway, by its database.
var states = state_pool.New[*impl.BehaviourState]()

type BehaviourModule struct{}

// CaddyModule gives the module its name in the config, schild.behaviour.
func (*BehaviourModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.behaviour", New: func() caddy.Module { return new(BehaviourModule) }}
}

// Build makes the rules of one config. The blocks and counters come from the
// config before.
func (*BehaviourModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.New(c, states.Take(c, func() *impl.BehaviourState { return impl.Open(ctx, c) })), nil
}

var _ modules.SchildServiceFactory = (*BehaviourModule)(nil)

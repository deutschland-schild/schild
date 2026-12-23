// Package caddymodule registers the behaviour rules, the rate limits and the blocks of
// clients with Caddy, as schild.behaviour. A build that does not import it starts only
// when schild.yaml switches all of them off.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
)

func init() {
	caddy.RegisterModule(new(BehaviourServiceFactory))
	command_line.Register(impl.FirewallCommand)
}

var behaviourStates = state_pool.New[*impl.BehaviourState]()

// BehaviourServiceFactory is the Caddy module schild.behaviour. Caddy makes an empty one
// for every config, and Build makes the BehaviourService that runs.
type BehaviourServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.behaviour.
func (*BehaviourServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.behaviour", New: func() caddy.Module { return new(BehaviourServiceFactory) }}
}

// Build takes over the blocks and counters of the config before.
func (*BehaviourServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewBehaviourService(c, behaviourStates.Take(c, func() *impl.BehaviourState { return impl.NewBehaviourState(ctx, c) })), nil
}

var _ modules.SchildServiceFactory = (*BehaviourServiceFactory)(nil)

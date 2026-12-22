// Package caddymodule registers the bot catalogue with Caddy, as schild.bots.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
)

func init() {
	caddy.RegisterModule(new(BotsServiceFactory))
}

var botsStates = state_pool.New[*impl.BotsState]()

// BotsServiceFactory is the Caddy module schild.bots. Caddy makes an empty one for every
// config, and Build makes the BotsService that runs.
type BotsServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.bots.
func (*BotsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.bots", New: func() caddy.Module { return new(BotsServiceFactory) }}
}

func (*BotsServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := botsStates.Take(c, func() *impl.BotsState { return impl.NewBotsState(c.BotsNow) })
	s, err := impl.NewBotsService(c.Config(), c.Sites, c.BotsNow, c.Log, state)
	if err != nil {
		return nil, err // not s: a nil pointer is no nil interface
	}
	return s, nil
}

var _ modules.SchildServiceFactory = (*BotsServiceFactory)(nil)

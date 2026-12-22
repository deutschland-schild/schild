// Package caddymodule registers the bot catalogue with Caddy. In a build that
// does not import it a client is what its User-Agent says: nobody knows which
// bot it names, and whether that is true.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
)

func init() {
	caddy.RegisterModule(new(BotsModule))
}

// learned holds what each running gateway learned over the network, by its
// database. It outlives a reload, the rest of the module does not.
var learned = state_pool.New[*bots.BotsState]()

type BotsModule struct{}

// CaddyModule gives the module its name in the config, schild.bots.
func (*BotsModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.bots", New: func() caddy.Module { return new(BotsModule) }}
}

// Build makes the bot catalogue of one config. What was learned over the network
// comes from the config before.
func (*BotsModule) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := learned.Take(c, func() *bots.BotsState { return bots.NewBotsState(c.BotsNow) })
	s, err := bots.NewService(c.Config(), c.Sites, c.BotsNow, c.Log, state)
	if err != nil {
		return nil, err
	}
	return s, nil
}

var (
	_ modules.SchildServiceFactory = (*BotsModule)(nil)
	_ modules.Bots                 = (*bots.Service)(nil)
)

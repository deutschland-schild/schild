// Package caddymodule registers crawler control with Caddy. A build that does
// not import it has no crawler policies.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
)

func init() {
	caddy.RegisterModule(new(CrawlersModule))
}

// controls holds the policies in force and the counts of each running gateway,
// by its database. They outlive a reload, the rest of the module does not.
var controls = state_pool.New[*crawlers.CrawlersState]()

type CrawlersModule struct{}

// CaddyModule gives the module its name in the config, schild.crawlers.
func (*CrawlersModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.crawlers", New: func() caddy.Module { return new(CrawlersModule) }}
}

// Build makes crawler control for one config. The policies in force and the counts
// come from the config before.
func (*CrawlersModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := controls.TakeOrLoad(c, func() (*crawlers.CrawlersState, error) { return crawlers.Load(ctx, c) })
	if err != nil {
		return nil, err
	}
	return crawlers.NewService(c, state), nil
}

var _ modules.SchildServiceFactory = (*CrawlersModule)(nil)

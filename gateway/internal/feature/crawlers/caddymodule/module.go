// Package caddymodule registers the crawler control with Caddy, as schild.crawlers.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers/impl"
)

func init() {
	caddy.RegisterModule(new(CrawlersServiceFactory))
}

var crawlersStates = state_pool.New[*impl.CrawlersState]()

// CrawlersServiceFactory is the Caddy module schild.crawlers. Caddy makes an empty one for
// every config, and Build makes the CrawlersService that runs.
type CrawlersServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.crawlers.
func (*CrawlersServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.crawlers", New: func() caddy.Module { return new(CrawlersServiceFactory) }}
}

func (*CrawlersServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := crawlersStates.TakeOrLoad(c, func() (*impl.CrawlersState, error) { return impl.LoadCrawlersState(ctx, c) })
	if err != nil {
		return nil, err
	}
	return impl.NewCrawlersService(c, state), nil
}

var _ modules.SchildServiceFactory = (*CrawlersServiceFactory)(nil)

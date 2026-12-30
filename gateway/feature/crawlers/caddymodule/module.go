// Package caddymodule registers the crawler control with Caddy, as schild.crawlers.
package caddymodule

import (
	"context"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/crawlers/internal"
)

func init() {
	caddy.RegisterModule(new(CrawlersServiceFactory))
}

var crawlersStates = state_pool.New[*internal.CrawlersState]()

// CrawlersServiceFactory is the Caddy module schild.crawlers. Caddy makes an empty one for
// every config, and Build makes the CrawlersService that runs.
type CrawlersServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.crawlers.
func (*CrawlersServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.crawlers", New: func() caddy.Module { return new(CrawlersServiceFactory) }}
}

func (*CrawlersServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := crawlersStates.Take(c, func() *internal.CrawlersState { return internal.NewCrawlersState(nil, time.Now()) })
	return internal.NewCrawlersService(c, state), nil
}

var _ modules.SchildServiceFactory = (*CrawlersServiceFactory)(nil)

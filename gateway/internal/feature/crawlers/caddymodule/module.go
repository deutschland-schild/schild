// Package caddymodule registers crawler control with Caddy. A build that does
// not import it has no crawler policies.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
)

func init() {
	caddy.RegisterModule(new(CrawlersModule))
}

// controls holds the policies in force and the counts of each running gateway,
// by its database. They outlive a reload, the rest of the module does not.
var controls = caddy.NewUsagePool()

type control struct {
	*crawlers.CrawlersState
	reg *prometheus.Registry // shows the counts; it lives as long as the gateway
}

// Destruct takes the counts out of the metrics, when no config uses them any more.
func (c control) Destruct() error {
	c.reg.Unregister(crawlers.Collector(c.CrawlersState))
	return nil
}

type CrawlersModule struct {
	store *store.Store // the key in controls, nil before Build
}

// CaddyModule gives the module its name in the config, schild.crawlers.
func (*CrawlersModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.crawlers", New: func() caddy.Module { return new(CrawlersModule) }}
}

// Build makes crawler control for one config. The policies in force and the counts
// come from the config before.
func (m *CrawlersModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	l, _, err := controls.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		l, err := crawlers.Load(ctx, c)
		return control{l, c.Metrics.Reg}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return crawlers.NewService(c, l.(control).CrawlersState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the policies and counts back ends them.
func (m *CrawlersModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := controls.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*CrawlersModule)(nil)
	_ caddy.CleanerUpper           = (*CrawlersModule)(nil)
)

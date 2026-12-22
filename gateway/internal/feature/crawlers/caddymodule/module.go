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
	*crawlers.Control
	reg *prometheus.Registry // shows the counts; it lives as long as the gateway
}

// Destruct implements caddy.Destructor.
func (c control) Destruct() error {
	c.reg.Unregister(crawlers.Collector(c.Control))
	return nil
}

// CrawlersModule is the Caddy module schild.crawlers.
type CrawlersModule struct {
	store *store.Store // the key in controls, nil before New
}

// CaddyModule implements caddy.Module.
func (*CrawlersModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.crawlers", New: func() caddy.Module { return new(CrawlersModule) }}
}

// New implements modules.Module.
func (m *CrawlersModule) New(ctx context.Context, c modules.Core) (modules.Running, error) {
	l, _, err := controls.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		l, err := crawlers.Load(ctx, c)
		return control{l, c.Metrics.Reg}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return crawlers.NewService(c, l.(control).Control), nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *CrawlersModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := controls.Delete(m.store)
	return err
}

var (
	_ modules.Module     = (*CrawlersModule)(nil)
	_ caddy.CleanerUpper = (*CrawlersModule)(nil)
)

// Package caddymodule registers the module schild.waf with Caddy. A build that
// does not import it inspects no request with rules, and starts only when
// schild.yaml switches every rule repository off.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
)

func init() {
	caddy.RegisterModule(new(WAFModule))
}

// opened holds the rules of each running gateway, by its database. They
// outlive a reload (impl.WAFState says why).
var opened = caddy.NewUsagePool()

type pooled struct{ *impl.WAFState }

// Destruct gives the compiled rules back, when no config uses them any more.
func (p pooled) Destruct() error {
	p.Close()
	return nil
}

// WAFModule is the Caddy module schild.waf.
type WAFModule struct {
	store *store.Store // the key in opened, nil before Build
}

// CaddyModule gives the module its name in the config, schild.waf.
func (*WAFModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.waf", New: func() caddy.Module { return new(WAFModule) }}
}

// Build makes the WAF of one config. The first one compiles the rules, the next
// take them over as they are.
func (m *WAFModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	r, _, err := opened.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		r, err := impl.Open(ctx, c)
		return pooled{r}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return impl.NewService(r.(pooled).WAFState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the rules back ends them.
func (m *WAFModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := opened.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*WAFModule)(nil)
	_ caddy.CleanerUpper           = (*WAFModule)(nil)
)

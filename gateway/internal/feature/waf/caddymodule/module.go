// Package caddymodule registers the module schild.waf with Caddy. A build that
// does not import it inspects no request with rules, and starts only when
// schild.yaml switches every rule repository off.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
)

func init() {
	caddy.RegisterModule(new(WAFModule))
}

// opened holds the rules of each running gateway, by its database. They
// outlive a reload (impl.WAFState says why).
var opened = state_pool.New[*impl.WAFState]()

// WAFModule is the Caddy module schild.waf.
type WAFModule struct{}

// CaddyModule gives the module its name in the config, schild.waf.
func (*WAFModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.waf", New: func() caddy.Module { return new(WAFModule) }}
}

// Build makes the WAF of one config. The first one compiles the rules, the next
// take them over as they are.
func (*WAFModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := opened.TakeOrLoad(c, func() (*impl.WAFState, error) { return impl.Open(ctx, c) })
	if err != nil {
		return nil, err
	}
	return impl.NewService(state), nil
}

var _ modules.SchildServiceFactory = (*WAFModule)(nil)

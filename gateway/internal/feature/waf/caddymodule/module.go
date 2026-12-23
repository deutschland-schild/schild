// Package caddymodule registers the module schild.waf with Caddy. A build that
// does not import it inspects no request with rules, and starts only when
// schild.yaml switches every rule repository off.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
)

func init() {
	caddy.RegisterModule(new(WAFServiceFactory))
	command_line.Register(impl.RulesCommand)
}

// wafStates has the rules of each running gateway. impl.WAFState says why they outlive
// a reload.
var wafStates = state_pool.New[*impl.WAFState]()

// WAFServiceFactory is the Caddy module schild.waf. Caddy makes an empty one for every
// config, and Build makes the WAFService that runs.
type WAFServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.waf.
func (*WAFServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.waf", New: func() caddy.Module { return new(WAFServiceFactory) }}
}

// Build compiles the rules for the first config only. The next ones take them over as
// they are.
func (*WAFServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := wafStates.TakeOrLoad(c, func() (*impl.WAFState, error) { return impl.LoadWAFState(ctx, c) })
	if err != nil {
		return nil, err
	}
	return impl.NewWAFService(state), nil
}

var _ modules.SchildServiceFactory = (*WAFServiceFactory)(nil)

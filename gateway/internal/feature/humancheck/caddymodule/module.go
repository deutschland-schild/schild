// Package caddymodule registers the browser check with Caddy, as schild.humancheck.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
)

func init() {
	caddy.RegisterModule(new(HumanCheckServiceFactory))
}

var humanCheckStates = state_pool.New[*impl.HumanCheckState]()

// HumanCheckServiceFactory is the Caddy module schild.humancheck. Caddy makes an empty one
// for every config, and Build makes the HumanCheckService that runs.
type HumanCheckServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.humancheck.
func (*HumanCheckServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.humancheck", New: func() caddy.Module { return new(HumanCheckServiceFactory) }}
}

func (*HumanCheckServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := humanCheckStates.TakeOrLoad(c, func() (*impl.HumanCheckState, error) { return impl.LoadHumanCheckState(ctx, c) })
	if err != nil {
		return nil, err
	}
	return impl.NewHumanCheckService(c, state), nil
}

var _ modules.SchildServiceFactory = (*HumanCheckServiceFactory)(nil)

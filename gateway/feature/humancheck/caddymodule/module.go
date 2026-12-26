// Package caddymodule registers the browser check with Caddy, as schild.humancheck.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/internal"
)

func init() {
	caddy.RegisterModule(new(HumanCheckServiceFactory))
}

var humanCheckStates = state_pool.New[*internal.HumanCheckState]()

// HumanCheckServiceFactory is the Caddy module schild.humancheck. Caddy makes an empty one
// for every config, and Build makes the HumanCheckService that runs.
type HumanCheckServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.humancheck.
func (*HumanCheckServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.humancheck", New: func() caddy.Module { return new(HumanCheckServiceFactory) }}
}

func (*HumanCheckServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewHumanCheckService(c, humanCheckStates.Take(c, internal.NewHumanCheckState)), nil
}

var _ modules.SchildServiceFactory = (*HumanCheckServiceFactory)(nil)

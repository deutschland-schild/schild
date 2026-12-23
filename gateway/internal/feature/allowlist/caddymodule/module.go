// Package caddymodule registers the allowlist with Caddy, as schild.allowlist.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
)

func init() {
	caddy.RegisterModule(new(AllowlistServiceFactory))
	command_line.Register(impl.AllowCommand)
}

var allowlistStates = state_pool.New[*impl.AllowlistState]()

// AllowlistServiceFactory is the Caddy module schild.allowlist. Caddy makes an empty one
// for every config, and Build makes the AllowlistService that runs.
type AllowlistServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.allowlist.
func (*AllowlistServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.allowlist", New: func() caddy.Module { return new(AllowlistServiceFactory) }}
}

func (*AllowlistServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	isFirstConfig := false
	state, err := allowlistStates.TakeOrLoad(c, func() (*impl.AllowlistState, error) {
		isFirstConfig = true
		return impl.LoadAllowlistState(ctx, c)
	})
	if err != nil {
		return nil, err
	}
	return impl.NewAllowlistService(c, state, isFirstConfig), nil
}

var _ modules.SchildServiceFactory = (*AllowlistServiceFactory)(nil)

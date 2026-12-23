// Package caddymodule registers the access lock with Caddy, as schild.accesslock.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl"
)

func init() {
	caddy.RegisterModule(new(AccessLockServiceFactory))
	command_line.Register(impl.LockCommand)
}

var accessLockStates = state_pool.New[*impl.AccessLockState]()

// AccessLockServiceFactory is the Caddy module schild.accesslock. Caddy makes an empty one
// for every config, and Build makes the AccessLockService that runs.
type AccessLockServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.accesslock.
func (*AccessLockServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.accesslock", New: func() caddy.Module { return new(AccessLockServiceFactory) }}
}

func (*AccessLockServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := accessLockStates.TakeOrLoad(c, func() (*impl.AccessLockState, error) { return impl.LoadAccessLockState(ctx, c) })
	if err != nil {
		return nil, err
	}
	return impl.NewAccessLockService(c, state), nil
}

var _ modules.SchildServiceFactory = (*AccessLockServiceFactory)(nil)

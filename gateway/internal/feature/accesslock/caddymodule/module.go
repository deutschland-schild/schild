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

func (*AccessLockServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewAccessLockService(c, accessLockStates.Take(c, impl.NewAccessLockState)), nil
}

var _ modules.SchildServiceFactory = (*AccessLockServiceFactory)(nil)

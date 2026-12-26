// Package caddymodule registers the access lock with Caddy, as schild.accesslock.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal"
)

func init() {
	caddy.RegisterModule(new(AccessLockServiceFactory))
	command_line.Register(internal.LockCommand)
}

var accessLockStates = state_pool.New[*internal.AccessLockState]()

// AccessLockServiceFactory is the Caddy module schild.accesslock. Caddy makes an empty one
// for every config, and Build makes the AccessLockService that runs.
type AccessLockServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.accesslock.
func (*AccessLockServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.accesslock", New: func() caddy.Module { return new(AccessLockServiceFactory) }}
}

func (*AccessLockServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewAccessLockService(c, accessLockStates.Take(c, internal.NewAccessLockState)), nil
}

func (*AccessLockServiceFactory) CheckCaddyConfig(next, running []byte, of modules.CaddyConfigFor) ([]string, error) {
	return nil, internal.CheckCaddyConfig(next, running, of)
}

func (*AccessLockServiceFactory) CheckUnknownSites(of modules.CaddyConfigFor) error {
	return internal.CheckUnknownSites(of)
}

var (
	_ modules.SchildServiceFactory = (*AccessLockServiceFactory)(nil)
	_ modules.ChecksCaddyConfig    = (*AccessLockServiceFactory)(nil)
	_ modules.ChecksUnknownSites   = (*AccessLockServiceFactory)(nil)
)

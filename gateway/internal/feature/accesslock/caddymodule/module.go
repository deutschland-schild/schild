// Package caddymodule registers the access lock with Caddy. A build that does
// not import it has no access lock and no maintenance mode.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

func init() {
	caddy.RegisterModule(new(AccessLockModule))
}

// locks holds the access lock of each running gateway, by its database. It
// outlives a reload, the rest of the module does not.
var locks = state_pool.New[*accesslock.AccessLockState]()

type AccessLockModule struct{}

// CaddyModule gives the module its name in the config, schild.accesslock.
func (*AccessLockModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.accesslock", New: func() caddy.Module { return new(AccessLockModule) }}
}

// Build makes the access lock of one config. The protections in force and the wrong
// passwords counted come from the config before.
func (*AccessLockModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := locks.TakeOrLoad(c, func() (*accesslock.AccessLockState, error) { return accesslock.Load(ctx, c) })
	if err != nil {
		return nil, err
	}
	return accesslock.NewService(c, state), nil
}

var _ modules.SchildServiceFactory = (*AccessLockModule)(nil)

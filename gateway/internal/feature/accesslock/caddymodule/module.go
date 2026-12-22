// Package caddymodule registers the access lock with Caddy. A build that does
// not import it has no access lock and no maintenance mode.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

func init() {
	caddy.RegisterModule(new(AccessLockModule))
}

// locks holds the access lock of each running gateway, by its database. It
// outlives a reload, the rest of the module does not.
var locks = caddy.NewUsagePool()

type lock struct{ *accesslock.AccessLockState }

// Destruct has nothing to close. A caddy.UsagePool takes only values that have it.
func (lock) Destruct() error { return nil }

type AccessLockModule struct {
	store *store.Store // the key in locks, nil before Build
}

// CaddyModule gives the module its name in the config, schild.accesslock.
func (*AccessLockModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.accesslock", New: func() caddy.Module { return new(AccessLockModule) }}
}

// Build makes the access lock of one config. The protections in force and the wrong
// passwords counted come from the config before.
func (m *AccessLockModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	l, _, err := locks.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		l, err := accesslock.Load(ctx, c)
		return lock{l}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return accesslock.NewService(c, l.(lock).AccessLockState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the lock back ends it.
func (m *AccessLockModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := locks.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*AccessLockModule)(nil)
	_ caddy.CleanerUpper           = (*AccessLockModule)(nil)
)

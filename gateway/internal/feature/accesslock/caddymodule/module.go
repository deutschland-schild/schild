// Package caddymodule registers the access lock with Caddy, as schild.accesslock.
package caddymodule

import (
	"context"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/for_caddy_config"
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

// CheckCaddyConfig refuses a reload that changes how a locked website is served. Behind
// upstream.url no reload takes the one website out of the lock.
func (*AccessLockServiceFactory) CheckCaddyConfig(next, running []byte, of modules.CaddyConfigFor) ([]string, error) {
	if running == nil || !of.Site.CaddyIngress() || of.Websites == nil {
		return nil, nil
	}
	locked, err := storedLocks(of.DataDir)
	if err != nil {
		return nil, err
	}
	return nil, for_caddy_config.CheckLockedWebsites(locked, for_caddy_config.ServedConfig{JSON: running, Websites: of.RunningWebsites}, for_caddy_config.ServedConfig{JSON: next, Websites: of.Websites})
}

// CheckUnknownSites refuses any such reload while a website is locked.
func (*AccessLockServiceFactory) CheckUnknownSites(of modules.CaddyConfigFor) error {
	locked, err := storedLocks(of.DataDir)
	if err != nil {
		return err
	}
	return for_caddy_config.CheckNothingLocked(locked, of.RunningWebsites)
}

func storedLocks(dataDir string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return impl.StoredLockedWebsites(ctx, dataDir)
}

var (
	_ modules.SchildServiceFactory = (*AccessLockServiceFactory)(nil)
	_ modules.ChecksCaddyConfig    = (*AccessLockServiceFactory)(nil)
	_ modules.ChecksUnknownSites   = (*AccessLockServiceFactory)(nil)
)

// Package caddymodule registers the allowlist with Caddy. A build that does
// not import it has no own addresses, neither of the operator nor of a website.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

func init() {
	caddy.RegisterModule(new(AllowlistModule))
}

// lists holds the list of each running gateway with the resolved DynDNS names,
// by its database. It outlives a reload, the rest of the module does not.
var lists = caddy.NewUsagePool()

type list struct{ *allowlist.AllowlistState }

// Destruct has nothing to close. A caddy.UsagePool takes only values that have it.
func (list) Destruct() error { return nil }

type AllowlistModule struct {
	store *store.Store // the key in lists, nil before Build
}

// CaddyModule gives the module its name in the config, schild.allowlist.
func (*AllowlistModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.allowlist", New: func() caddy.Module { return new(AllowlistModule) }}
}

// Build makes the allowlist of one config. The addresses of DynDNS names that are
// already known come from the config before.
func (m *AllowlistModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	l, loaded, err := lists.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		l, err := allowlist.Load(ctx, c)
		return list{l}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return allowlist.NewService(c, l.(list).AllowlistState, !loaded), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the list back ends it.
func (m *AllowlistModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := lists.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*AllowlistModule)(nil)
	_ caddy.CleanerUpper           = (*AllowlistModule)(nil)
)

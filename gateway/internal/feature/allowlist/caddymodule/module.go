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

type list struct{ *allowlist.List }

// Destruct implements caddy.Destructor.
func (list) Destruct() error { return nil }

// AllowlistModule is the Caddy module schild.allowlist.
type AllowlistModule struct {
	store *store.Store // the key in lists, nil before New
}

// CaddyModule implements caddy.Module.
func (*AllowlistModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.allowlist", New: func() caddy.Module { return new(AllowlistModule) }}
}

// New implements modules.Module.
func (m *AllowlistModule) New(ctx context.Context, c modules.Core) (modules.Running, error) {
	l, loaded, err := lists.LoadOrNew(c.Store, func() (caddy.Destructor, error) {
		l, err := allowlist.Load(ctx, c)
		return list{l}, err
	})
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return allowlist.NewService(c, l.(list).List, !loaded), nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *AllowlistModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := lists.Delete(m.store)
	return err
}

var (
	_ modules.Module     = (*AllowlistModule)(nil)
	_ caddy.CleanerUpper = (*AllowlistModule)(nil)
)

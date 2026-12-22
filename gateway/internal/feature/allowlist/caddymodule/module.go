// Package caddymodule registers the allowlist with Caddy. A build that does
// not import it has no own addresses, neither of the operator nor of a website.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

func init() {
	caddy.RegisterModule(new(AllowlistModule))
}

// lists holds the list of each running gateway with the resolved DynDNS names,
// by its database. It outlives a reload, the rest of the module does not.
var lists = state_pool.New[*allowlist.AllowlistState]()

type AllowlistModule struct{}

// CaddyModule gives the module its name in the config, schild.allowlist.
func (*AllowlistModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.allowlist", New: func() caddy.Module { return new(AllowlistModule) }}
}

// Build makes the allowlist of one config. The addresses of DynDNS names that are
// already known come from the config before.
func (*AllowlistModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	first := false
	state, err := lists.TakeOrLoad(c, func() (*allowlist.AllowlistState, error) {
		first = true
		return allowlist.Load(ctx, c)
	})
	if err != nil {
		return nil, err
	}
	return allowlist.NewService(c, state, first), nil
}

var _ modules.SchildServiceFactory = (*AllowlistModule)(nil)

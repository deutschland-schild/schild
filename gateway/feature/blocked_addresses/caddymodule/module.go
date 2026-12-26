// Package caddymodule registers the blocked addresses of the websites with Caddy, as
// schild.blocked_addresses.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/blocked_addresses/internal"
)

func init() {
	caddy.RegisterModule(new(BlockedAddressesServiceFactory))
}

var blockedAddressesStates = state_pool.New[*internal.BlockedAddressesState]()

// BlockedAddressesServiceFactory is the Caddy module schild.blocked_addresses. Caddy makes an
// empty one for every config, and Build makes the BlockedAddressesService that runs.
type BlockedAddressesServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.blocked_addresses.
func (*BlockedAddressesServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.blocked_addresses", New: func() caddy.Module { return new(BlockedAddressesServiceFactory) }}
}

func (*BlockedAddressesServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewBlockedAddressesService(c, blockedAddressesStates.Take(c, internal.NewBlockedAddressesState)), nil
}

var _ modules.SchildServiceFactory = (*BlockedAddressesServiceFactory)(nil)

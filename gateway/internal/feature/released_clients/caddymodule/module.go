// Package caddymodule registers the released clients with Caddy, as schild.released_clients.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients/impl"
)

func init() {
	caddy.RegisterModule(new(ReleasedClientsServiceFactory))
}

var releasedClientsStates = state_pool.New[*impl.ReleasedClientsState]()

// ReleasedClientsServiceFactory is the Caddy module schild.released_clients. Caddy makes one
// for every config, and Build makes the ReleasedClientsService that runs. It has no settings.
type ReleasedClientsServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.released_clients.
func (*ReleasedClientsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.released_clients", New: func() caddy.Module { return new(ReleasedClientsServiceFactory) }}
}

func (*ReleasedClientsServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewReleasedClientsService(c, releasedClientsStates.Take(c, impl.NewReleasedClientsState)), nil
}

var _ modules.SchildServiceFactory = (*ReleasedClientsServiceFactory)(nil)

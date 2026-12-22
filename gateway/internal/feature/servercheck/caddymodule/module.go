// Package caddymodule registers the server check with Caddy. A build that does
// not import it shows no servers and takes no reports of schild-agent.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

func init() {
	caddy.RegisterModule(new(ServerCheckModule))
}

// usages holds the used limits of the agent listener of each running gateway,
// by its database. They outlive a reload, the rest of the module does not.
var usages = state_pool.New[*servercheck.ServerCheckState]()

type ServerCheckModule struct{}

// CaddyModule gives the module its name in the config, schild.servercheck.
func (*ServerCheckModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.servercheck", New: func() caddy.Module { return new(ServerCheckModule) }}
}

// Build makes the server check of one config. The used limits of the agent listener
// come from the config before, so a reload gives nobody new ones.
func (*ServerCheckModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := usages.Take(c, func() *servercheck.ServerCheckState {
		return servercheck.NewServerCheckState(servercheck.DefaultLimits)
	})
	return servercheck.NewService(ctx, c, state), nil
}

var _ modules.SchildServiceFactory = (*ServerCheckModule)(nil)

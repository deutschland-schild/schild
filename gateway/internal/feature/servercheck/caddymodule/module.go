// Package caddymodule registers the server check with Caddy, as schild.servercheck. A build
// that does not import it shows no servers and takes no reports of schild-agent.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/impl"
)

func init() {
	caddy.RegisterModule(new(ServerCheckServiceFactory))
	command_line.Register(impl.CheckCommand)
}

// serverCheckStates outlive a reload, so it gives no sender of the agent listener new limits.
var serverCheckStates = state_pool.New[*impl.ServerCheckState]()

// ServerCheckServiceFactory is the Caddy module schild.servercheck. Caddy makes an empty one
// for every config, and Build makes the ServerCheckService that runs.
type ServerCheckServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.servercheck.
func (*ServerCheckServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.servercheck", New: func() caddy.Module { return new(ServerCheckServiceFactory) }}
}

func (*ServerCheckServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := serverCheckStates.Take(c, func() *impl.ServerCheckState {
		return impl.NewServerCheckState(impl.DefaultLimits)
	})
	return impl.NewServerCheckService(ctx, c, state), nil
}

var _ modules.SchildServiceFactory = (*ServerCheckServiceFactory)(nil)

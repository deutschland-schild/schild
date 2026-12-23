// Package caddymodule registers the module schild.agentapi with Caddy. A build
// that does not import it has no agent API, and starts only while the agent API is
// switched off: agent_api.enabled false in schild.yaml, or the switch of the
// dashboard.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
)

func init() {
	caddy.RegisterModule(new(AgentAPIServiceFactory))
	command_line.Register(impl.TokenCommand)
}

// agentAPIStates holds the state of each running gateway, by its database. It outlives a
// reload (impl.AgentAPIState says why).
var agentAPIStates = state_pool.New[*impl.AgentAPIState]()

// AgentAPIServiceFactory is the Caddy module schild.agentapi. Caddy makes an empty one
// for every config, and Build makes the AgentAPIService that runs.
type AgentAPIServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.agentapi.
func (*AgentAPIServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.agentapi", New: func() caddy.Module { return new(AgentAPIServiceFactory) }}
}

// Build makes the agent API of one config. The first one reads the switch, the
// next go on with it.
func (*AgentAPIServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := agentAPIStates.Take(c, func() *impl.AgentAPIState { return impl.NewAgentAPIState(ctx, c) })
	return impl.NewAgentAPIService(c, state), nil
}

var _ modules.SchildServiceFactory = (*AgentAPIServiceFactory)(nil)

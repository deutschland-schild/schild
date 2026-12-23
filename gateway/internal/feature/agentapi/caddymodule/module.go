// Package caddymodule registers the module schild.agentapi with Caddy. A build
// that does not import it has no agent API, and does not start when somebody switched
// it on in the dashboard.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
)

func init() {
	caddy.RegisterModule(new(AgentAPIServiceFactory))
	command_line.Register(impl.TokenCommand)
}

// agentAPIStates holds the state of each running gateway, by its database. It outlives a
// reload (impl.AgentAPIState says why).
var agentAPIStates = state_pool.New[*impl.AgentAPIState]()

// AgentAPIServiceFactory is the Caddy module schild.agentapi. Caddy makes one for
// every config and fills in its settings, and Build makes the AgentAPIService that runs.
type AgentAPIServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.AgentAPIConfig
}

// CaddyModule gives the module its name in the config, schild.agentapi.
func (*AgentAPIServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.agentapi", New: func() caddy.Module { return new(AgentAPIServiceFactory) }}
}

func (m *AgentAPIServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *AgentAPIServiceFactory) Validate() error { return m.Check() }

// OwnListener keeps the address free of other listeners also while the API is off.
func (m *AgentAPIServiceFactory) OwnListener() modules.OwnListener {
	return modules.OwnListener{Setting: "agentapi.listen", Address: m.Listen, Opens: m.On()}
}

// Build makes the agent API of one config. The first one reads the switch, the
// next go on with it.
func (m *AgentAPIServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := agentAPIStates.Take(c, func() *impl.AgentAPIState { return impl.NewAgentAPIState(ctx, c) })
	return impl.NewAgentAPIService(m.AgentAPIConfig, c, state), nil
}

var (
	_ modules.SchildServiceFactory = (*AgentAPIServiceFactory)(nil)
	_ modules.HasOwnListener       = (*AgentAPIServiceFactory)(nil)
	_ caddy.Provisioner            = (*AgentAPIServiceFactory)(nil)
	_ caddy.Validator              = (*AgentAPIServiceFactory)(nil)
)

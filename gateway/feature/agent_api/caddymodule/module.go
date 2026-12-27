// Package caddymodule registers the module schild.agent_api with Caddy. A build
// that does not import it has no agent API, and does not start when somebody switched
// it on in the dashboard.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/agent_api/config"
	"github.com/deutschland-schild/schild/gateway/feature/agent_api/internal"
)

func init() {
	caddy.RegisterModule(new(AgentAPIServiceFactory))
	command_line.Register(internal.TokenCommand)
}

// agentAPIStates holds the state of each running gateway. It outlives a reload
// (internal.AgentAPIState says why).
var agentAPIStates = state_pool.New[*internal.AgentAPIState]()

// AgentAPIServiceFactory is the Caddy module schild.agent_api. Caddy makes one for
// every config and fills in its settings, and Build makes the AgentAPIService that runs.
type AgentAPIServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.AgentAPIConfig
}

// CaddyModule gives the module its name in the config, schild.agent_api.
func (*AgentAPIServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.agent_api", New: func() caddy.Module { return new(AgentAPIServiceFactory) }}
}

func (m *AgentAPIServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *AgentAPIServiceFactory) Validate() error { return m.Check() }

// OwnListener keeps the address free of other listeners also while the API is off.
func (m *AgentAPIServiceFactory) OwnListener() modules.OwnListener {
	return modules.OwnListener{Setting: "agent_api.listen", Address: m.Listen, Opens: m.On()}
}

func (m *AgentAPIServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewAgentAPIService(m.AgentAPIConfig, c, agentAPIStates.Take(c, internal.NewAgentAPIState)), nil
}

var (
	_ modules.SchildServiceFactory = (*AgentAPIServiceFactory)(nil)
	_ modules.ProvidesOwnListener  = (*AgentAPIServiceFactory)(nil)
	_ caddy.Provisioner            = (*AgentAPIServiceFactory)(nil)
	_ caddy.Validator              = (*AgentAPIServiceFactory)(nil)
)

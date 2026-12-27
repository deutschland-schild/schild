// Package agent_apitest is what the tests of others need of the agent API (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package agent_apitest

import (
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/agent_api/config"
	"github.com/deutschland-schild/schild/gateway/feature/agent_api/internal"
)

// AgentAPIService is the service of the module.
type AgentAPIService = internal.AgentAPIService

// NewAgentAPIService counts on in state.
func NewAgentAPIService(settings config.AgentAPIConfig, core modules.SchildCore, state *AgentAPIState) *AgentAPIService {
	return internal.NewAgentAPIService(settings, core, state)
}

// AgentAPIState is what the agent API keeps over a reload.
type AgentAPIState = internal.AgentAPIState

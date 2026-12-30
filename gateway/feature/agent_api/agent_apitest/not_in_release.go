//go:build !release

package agent_apitest

import (
	"github.com/deutschland-schild/schild/gateway/feature/agent_api/internal"
)

// AgentConfigVersion is the hash of the settings and the local rules, as the agent API reports it.
func AgentConfigVersion(settings []byte, localRules string) string {
	return internal.ConfigVersion(settings, localRules)
}

// TokenCommand is `schild token`.
var TokenCommand = internal.TokenCommand

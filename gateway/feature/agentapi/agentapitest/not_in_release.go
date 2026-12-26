//go:build !release

package agentapitest

import (
	"github.com/deutschland-schild/schild/gateway/feature/agentapi/internal"
)

// AgentConfigVersion is the hash of the settings and the local rules, as the agent API reports it.
func AgentConfigVersion(settings []byte, localRules string) string {
	return internal.ConfigVersion(settings, localRules)
}

// TokenCommand is `schild token`.
var TokenCommand = internal.TokenCommand

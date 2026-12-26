//go:build !release

package agentapitest

import (
	"github.com/deutschland-schild/schild/gateway/feature/agentapi/impl"
)

// AgentConfigVersion is the hash of the settings and the local rules, as the agent API reports it.
func AgentConfigVersion(settings []byte, localRules string) string {
	return impl.ConfigVersion(settings, localRules)
}

// TokenCommand is `schild token`.
var TokenCommand = impl.TokenCommand

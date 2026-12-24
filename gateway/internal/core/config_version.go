package core

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// What the gateway does for the module schild.agentapi.

// forAgentAPI is TEMPORARY, see modules.ForAgentAPI.
func (gw *Gateway) forAgentAPI() modules.ForAgentAPI {
	return modules.ForAgentAPI{
		ConfigVersion: func() string { return *gw.configHash.Load() },
		Released:      func(ip netip.Addr) bool { return gw.Released.Running(ip, time.Now()) },

		Exceptions: modules.AgentExceptions{List: gw.listRuleExceptions, Create: gw.createRuleException, Remove: gw.removeRuleException},
	}
}

// setConfigHash sets the config version of the agent API: schild.yaml and rules.d
// as loaded.
func (gw *Gateway) setConfigHash(localRules string) {
	raw, _ := os.ReadFile(gw.opts.ConfigPath)
	h := sha256.New()
	h.Write(raw)
	h.Write([]byte{0})
	h.Write([]byte(localRules))
	hash := hex.EncodeToString(h.Sum(nil))
	gw.configHash.Store(&hash)
	gw.loaded.Store(&loadedConfig{schildYAML: raw, localRules: localRules})
}

// loadedConfig are schild.yaml and the rules of rules.d.
type loadedConfig struct {
	schildYAML []byte
	localRules string
}

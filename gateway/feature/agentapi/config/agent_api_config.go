// Package config is what an operator can set for the agent API: the JSON of the Caddy
// module schild.agentapi, its defaults and its checks. It imports nothing of the agent
// API, so the module and the service can both use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"regexp"

	"github.com/deutschland-schild/schild/contract"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// AgentAPIConfig is the API for programs on this server, on a listener of its own
// (FEAT-13, ADR-0007). In the Caddyfile it is the
// block agentapi of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.agentapi
//
// Tokens are no setting: `schild token add` makes them on
// the host, and they are stored hashed. A change needs a reload.
type AgentAPIConfig struct {
	// Enabled is nil until SetDefaults, which switches it on: without a token every
	// call answers 401. false is final. With true the switch in the dashboard decides.
	Enabled *bool `json:"enabled"`
	// Listen is a loopback address, or every interface for a container whose port is
	// published on the loopback of its host. Outside a container schild does not open
	// the latter unless SCHILD_AGENT_API_ANY_INTERFACE=1.
	Listen string `json:"listen"`
	// RequestsPerMinute and MaxConcurrent hold per token.
	RequestsPerMinute int `json:"requests_per_minute"`
	MaxConcurrent     int `json:"max_concurrent"`
	// LogDays is how long the call log is kept.
	LogDays int `json:"log_days"`
	// BlockWritesPerHour are the blocks one token may set and lift in a rolling hour,
	// MaxAgentBlocks those of all tokens that may run at once (D42).
	BlockWritesPerHour int `json:"block_writes_per_hour"`
	MaxAgentBlocks     int `json:"max_agent_blocks"`
}

// On reports whether the settings have the agent API on. The dashboard can still switch
// it off.
func (c *AgentAPIConfig) On() bool { return c.Enabled != nil && *c.Enabled }

// SetDefaults fills in what is not set.
func (c *AgentAPIConfig) SetDefaults() {
	if c.Enabled == nil {
		on := true
		c.Enabled = &on
	}
	config_defaults.SetIfZero(&c.Listen, contractapi.DefaultListen)
	config_defaults.SetIfZero(&c.RequestsPerMinute, 120)
	config_defaults.SetIfZero(&c.MaxConcurrent, 2)
	config_defaults.SetIfZero(&c.LogDays, contractapi.DefaultLogDays)
	config_defaults.SetIfZero(&c.BlockWritesPerHour, contractapi.DefaultBlockWritesPerHour)
	config_defaults.SetIfZero(&c.MaxAgentBlocks, contractapi.DefaultMaxAgentBlocks)
}

// address has no address of a network: the API speaks plain HTTP.
var address = regexp.MustCompile(`^(127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|0\.0\.0\.0|\[::1?\]|localhost):[0-9]{1,5}$`)

// Check refuses settings the API must not run with, also while it is off. Call it after
// SetDefaults. That no other listener has its address is a check of the core, which knows
// them all.
func (c *AgentAPIConfig) Check() error {
	if !address.MatchString(c.Listen) {
		return invalid("listen", "%q is not a loopback address with a port, or 0.0.0.0 or [::] in a container", c.Listen)
	}
	for _, n := range []struct {
		key        string
		value, max int
	}{
		{"requests_per_minute", c.RequestsPerMinute, 600},
		{"max_concurrent", c.MaxConcurrent, 8},
		{"log_days", c.LogDays, 90},
		{"block_writes_per_hour", c.BlockWritesPerHour, 36000},
		{"max_agent_blocks", c.MaxAgentBlocks, 4096},
	} {
		if n.value < 1 || n.value > n.max {
			return invalid(n.key, "%d is not between 1 and %d", n.value, n.max)
		}
	}
	return nil
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "agentapi."+key+": "+format, args...)
}

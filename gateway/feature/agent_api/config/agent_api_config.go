// Package config is what an operator can set for the agent API: the JSON of the Caddy
// module schild.agent_api, its defaults and its checks. It imports nothing of the agent
// API, so the module and the service can both use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"regexp"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// AgentAPIConfig is the API for programs on this server, on a listener of its own
// (FEAT-13, ADR-0007). In the Caddyfile it is the
// block agent_api of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.agent_api
//
// Tokens are no setting: `schild token add` makes them on
// the host, and they are stored hashed. A change needs a reload.
type AgentAPIConfig struct {
	// Enabled is nil until SetDefaults, which switches it on: without a token every
	// call answers 401. false is final. With true the switch in the dashboard decides.
	Enabled *bool `json:"enabled" caddyfile:"switch"`
	// Listen is a loopback address, or every interface for a container whose port is
	// published on the loopback of its host. Outside a container schild does not open
	// the latter unless SCHILD_AGENT_API_ANY_INTERFACE=1.
	Listen string `json:"listen" caddyfile:"argument"`
	// RequestsPerMinutePerToken and MaxConcurrentPerToken hold per token.
	RequestsPerMinutePerToken int `json:"requests_per_minute_per_token"`
	MaxConcurrentPerToken     int `json:"max_concurrent_per_token"`
	// KeepLog is how long the call log is kept, in whole days.
	KeepLog caddy.Duration `json:"keep_log"`
	// BlockWritesPerHourPerToken are the blocks one token may set and lift in a rolling hour,
	// MaxAgentBlocks those of all tokens that may run at once (D42).
	BlockWritesPerHourPerToken int `json:"block_writes_per_hour_per_token"`
	MaxAgentBlocks             int `json:"max_agent_blocks"`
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
	config_defaults.SetIfZero(&c.RequestsPerMinutePerToken, 120)
	config_defaults.SetIfZero(&c.MaxConcurrentPerToken, 2)
	config_defaults.SetIfZero(&c.KeepLog, caddy.Duration(contractapi.DefaultLogDays*duration_settings.Day))
	config_defaults.SetIfZero(&c.BlockWritesPerHourPerToken, contractapi.DefaultBlockWritesPerHour)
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
	if err := duration_settings.Check(c.KeepLog, duration_settings.Day, duration_settings.Day, 90*duration_settings.Day); err != nil {
		return invalid("keep_log", "%v", err)
	}
	for _, n := range []struct {
		key        string
		value, max int
	}{
		{"requests_per_minute_per_token", c.RequestsPerMinutePerToken, 600},
		{"max_concurrent_per_token", c.MaxConcurrentPerToken, 8},
		{"block_writes_per_hour_per_token", c.BlockWritesPerHourPerToken, 36000},
		{"max_agent_blocks", c.MaxAgentBlocks, 4096},
	} {
		if n.value < 1 || n.value > n.max {
			return invalid(n.key, "%d is not between 1 and %d", n.value, n.max)
		}
	}
	return nil
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "agent_api."+key+": "+format, args...)
}

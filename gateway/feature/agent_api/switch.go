package agent_api

import (
	"context"
	"errors"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/firewall"
)

// AgentAPI is the module schild.agent_api for the dashboard, which shows its switch and
// turns it (FEAT-13, ADR-0007).
type AgentAPI interface {
	AgentAPISwitch(ctx context.Context) Switch
	// SetAgentAPI opens or closes the listener before it returns; nil gives the
	// switch back to the config. After ErrListen and
	// ErrOffInConfig the switch is as it was, and is returned.
	SetAgentAPI(ctx context.Context, enabled *bool, user string) (Switch, error)
	// CallLogDays is how long the call log is kept.
	CallLogDays() int
	// FirewallState is what `schild firewall run` said in its last call
	// (FEAT-10); ok is false before the first one.
	FirewallState() (last firewall.Report, ok bool)
}

// Switch is the answer of getAgentAPI and setAgentAPI.
type Switch struct {
	// Enabled is what holds: off when the config says so, else the value of
	// the dashboard, else on.
	Enabled       bool        `json:"enabled"`
	ConfigEnabled bool        `json:"config_enabled"`
	Source        author.Kind `json:"source"`
	Listen        string      `json:"listen"`
	// Listening: the listener is open. Error says why not while Enabled.
	Listening      bool    `json:"listening"`
	Error          string  `json:"error,omitempty"`
	ActiveTokens   int     `json:"active_tokens"`
	FirewallTokens int     `json:"firewall_tokens"`
	UpdatedAt      *string `json:"updated_at"`
	Actor          *string `json:"actor"`
}

// ErrListen: the listener of the agent API did not open.
// ErrOffInConfig: the settings of the module have enabled false, which only a
// reload with other settings takes back.
var (
	ErrListen      = errors.New("agent API listener did not open")
	ErrOffInConfig = errors.New("agent API is off in the config")
)

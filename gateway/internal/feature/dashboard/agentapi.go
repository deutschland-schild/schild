package dashboard

import (
	"context"
	"errors"

	"github.com/deutschland-schild/schild/contract/firewall"
)

// SwitchesAgentAPI is the module with the agent API: the dashboard shows and
// turns its switch (FEAT-13, ADR-0007).
type SwitchesAgentAPI interface {
	AgentAPISwitch(ctx context.Context) AgentAPISwitch
	// SetAgentAPI opens or closes the listener before it returns; nil gives the
	// switch back to schild.yaml. After ErrAgentAPIListen and
	// ErrAgentAPIConfigOff the switch is as it was, and is returned.
	SetAgentAPI(ctx context.Context, enabled *bool, user string) (AgentAPISwitch, error)
	// FirewallState is what `schild firewall run` said in its last call
	// (FEAT-10); ok is false before the first one.
	FirewallState() (last firewall.Report, ok bool)
}

// AgentAPISwitch is the answer of getAgentAPI and setAgentAPI.
type AgentAPISwitch struct {
	// Enabled is what holds: off when schild.yaml says so, else the value of
	// the dashboard, else on.
	Enabled       bool   `json:"enabled"`
	ConfigEnabled bool   `json:"config_enabled"`
	Source        string `json:"source"`
	Listen        string `json:"listen"`
	// Listening: the listener is open. Error says why not while Enabled.
	Listening      bool    `json:"listening"`
	Error          string  `json:"error,omitempty"`
	ActiveTokens   int     `json:"active_tokens"`
	FirewallTokens int     `json:"firewall_tokens"`
	UpdatedAt      *string `json:"updated_at"`
	Actor          *string `json:"actor"`
}

// ErrAgentAPIListen: the listener of the agent API did not open.
// ErrAgentAPIConfigOff: schild.yaml has enabled false, which only the file
// takes back.
var (
	ErrAgentAPIListen    = errors.New("agent API listener did not open")
	ErrAgentAPIConfigOff = errors.New("agent API is off in schild.yaml")
)

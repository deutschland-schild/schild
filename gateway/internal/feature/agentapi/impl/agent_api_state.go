package impl

import (
	"sync"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// AgentAPIState is what a reload must not lose: the switch, what each token has
// used of its limits and budgets, the calls that wait for the call log, and what
// the firewall of the host said last. During a reload two configs work on it.
type AgentAPIState struct {
	agentSwitch  persistentSwitchState
	limits       sync.Map // token id -> *tokenLimit
	blockWrites  blockWrites
	firewall     firewallReports
	eventStreams eventStreams
	calls        chan store.AgentCall
	refusedCalls refusedCalls
	loaded       bool // AgentAPIService.Load has read the switch
}

// NewAgentAPIState returns the state of a gateway that starts.
func NewAgentAPIState() *AgentAPIState {
	return &AgentAPIState{calls: make(chan store.AgentCall, 1024)}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AgentAPIState) Destruct() error { return nil }

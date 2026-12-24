package impl

import (
	"context"
	"sync"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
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
}

// NewAgentAPIState returns the state of a gateway that starts, with the switch
// as it is stored.
func NewAgentAPIState(ctx context.Context, core modules.SchildCore) *AgentAPIState {
	s := &AgentAPIState{calls: make(chan store.AgentCall, 1024)}
	s.agentSwitch.load(ctx, core.Store, core.Log)
	return s
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AgentAPIState) Destruct() error { return nil }

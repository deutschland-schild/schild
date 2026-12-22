package impl

import (
	"context"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/firewall"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// AgentAPIState is what a reload must not lose: the switch, what each token has
// used of its limits and budgets, the calls that wait for the call log, and what
// the firewall of the host said last. During a reload two configs work on it.
type AgentAPIState struct {
	toggle   persistentSwitchState
	limits   sync.Map // token id -> *tokenLimit
	blocks   blockWrites
	firewall firewallReports
	streams  eventStreams
	calls    chan store.AgentCall
	refused  refusedCalls
}

// NewAgentAPIState returns the state of a gateway that starts, with the switch
// as it is stored.
func NewAgentAPIState(ctx context.Context, core modules.SchildCore) *AgentAPIState {
	s := &AgentAPIState{calls: make(chan store.AgentCall, 1024)}
	s.toggle.load(ctx, core.Store, core.Log)
	return s
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AgentAPIState) Destruct() error { return nil }

// blockWrites are the changing calls of each token in the window of the budget.
type blockWrites struct {
	mu     sync.Mutex // one decision at a time
	writes map[string][]time.Time
}

// firewallReports is the handoff to `schild firewall run`.
type firewallReports struct {
	mu   sync.Mutex
	last firewall.Report
	// sent remembers the clients of the last answers by revision, so that a
	// report of what was applied names the clients the table holds.
	sent  map[string]map[string]bool
	order []string
}

// eventStreams counts the open calls of /events/stream.
type eventStreams struct {
	mu   sync.Mutex
	open int
}

// refusedCalls counts the 429 answers per token and minute. Each is one row of
// the call log.
type refusedCalls struct {
	mu sync.Mutex
	n  map[refusedKey]int
}

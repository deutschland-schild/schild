package internal

import (
	"sync"
	"time"
)

// ServerCheckState is how much of the limits is used, and the check of this server that
// was asked for. It outlives a reload: a sender must not get its budget anew, and a second
// check must not start next to the first.
type ServerCheckState struct {
	// dependencies
	agentLimits AgentListenerLimits

	// state
	verifySlots                       chan struct{}
	requestCounts                     *requestCounter
	sharedBodyBudget, agentBodyBudget *byteBudget
	connections                       *openConnections

	localCheckLock        sync.Mutex
	localCheckRequestedAt time.Time
	localCheckState       string // "", queued, running
}

// NewServerCheckState is the state of a gateway nobody has called yet.
func NewServerCheckState(limits AgentListenerLimits) *ServerCheckState {
	return &ServerCheckState{agentLimits: limits, verifySlots: make(chan struct{}, limits.VerifyConcurrency), requestCounts: newRequestCounter(),
		sharedBodyBudget: &byteBudget{max: limits.BodyBudget}, agentBodyBudget: &byteBudget{max: limits.LaneBudget}, connections: newOpenConnections(limits.MaxConns, limits.MaxConnsPerPeer)}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*ServerCheckState) Destruct() error { return nil }

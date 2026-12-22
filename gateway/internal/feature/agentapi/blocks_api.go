package agentapi

import (
	"net/netip"
	"time"
)

// The behaviour engine (FEAT-05) is reached through this consumer-side
// interface: the agent API names the block operations it needs, and
// internal/app wires the engine (internal/feature/behaviour) in. This keeps
// the boundary free of imports from internal/feature/*.

// BlockEngine is the part of the behaviour engine the agent API's block
// writes use. *behaviour.Engine in internal/feature/behaviour implements it.
type BlockEngine interface {
	AgentBlocks() int
	ActiveBlock(ip netip.Addr) (BlockInfo, bool)
	RunningBlocks() []RunningBlock
	NewIncident() string
	SetAgentBlock(a AgentBlock) (BlockInfo, bool)
	IncidentRunning(incident string) bool
	LiftIncident(incident string) bool
}

// RunningBlock is an active block keyed by client prefix (IPv4 /32 or IPv6 /64).
type RunningBlock struct {
	Key netip.Prefix
	BlockInfo
}

// BlockInfo is the running block of one client key.
type BlockInfo struct {
	Scenario  string
	Since     time.Time
	Until     time.Time
	Level     int
	Incident  string
	EventID   string
	NetClass  string
	Duration  time.Duration
	Persisted bool
	Taken     bool
}

// AgentBlock is a block set through the agent API.
type AgentBlock struct {
	IP       netip.Addr
	TokenID  string
	Source   string
	NetClass string
	Duration time.Duration
	Incident string
	EventID  string
	Time     time.Time
}

// AgentSource is the prefix of a block an agent set: agent:<token id>.
const AgentSource = "agent:"

// blockKeyOf is the client key of addr and its prefix length (IPv4 /32 or
// IPv6 /64).
func blockKeyOf(addr netip.Addr) (netip.Prefix, int) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Prefix{}, 0
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32), 32
	}
	p, _ := addr.WithZone("").Prefix(64)
	return p, 64
}

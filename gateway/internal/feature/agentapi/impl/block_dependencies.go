package impl

import (
	"context"
	"net/netip"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// blockDependencies is what the block writes need from the gateway. nil on AgentAPIService: the
// two operations answer 404.
type blockDependencies struct {
	// blocks are of the module schild.behaviour, from Connect. nil in a build without it:
	// then the operations answer 404 too.
	blocks behaviour.Blocks
	mode   func() string
	// isOwn: on the allowlist, an address of this host or a trusted proxy.
	isOwn func(ip netip.Addr) bool
	// isReleased: an unblock exception of the operator runs for this client.
	isReleased func(ip netip.Addr) bool
	// NetClass of an address from the geo data ("" unknown).
	NetClass func(ip netip.Addr) netclass.Class
	emit     func(id, typ string, t time.Time, data any, idx events.Index)
	Incident func(in *stored_events.Incident)
	// FlushIncidents stores what Incident queued, until ctx ends.
	FlushIncidents func(ctx context.Context)

	*blockWrites
}

// blockWrites are the changing calls of each token in the window of the budget.
type blockWrites struct {
	mu     sync.Mutex // one decision at a time
	writes map[string][]time.Time
}

func (s *AgentAPIService) blockDependencies() *blockDependencies {
	c := s.core
	return &blockDependencies{blockWrites: &s.AgentAPIState.blockWrites,
		mode: func() string { return c.Settings.Mode() },
		isOwn: func(ip netip.Addr) bool {
			ip = ip.Unmap()
			return ip.IsValid() && s.ownAddresses()(netip.PrefixFrom(ip, ip.BitLen()))
		},
		isReleased: func(ip netip.Addr) bool { return s.releasedClients.Running(ip, time.Now()) },
		NetClass:   func(ip netip.Addr) netclass.Class { return s.geo.Lookup(ip).NetClass },
		emit: func(id, typ string, t time.Time, data any, idx events.Index) {
			s.eventLog.EmitWithID(id, typ, t, data, idx)
		},
		Incident:       func(in *stored_events.Incident) { s.eventLog.QueueIncident(in) },
		FlushIncidents: func(ctx context.Context) { s.eventLog.FlushIncidents(ctx) }}
}

func (s *AgentAPIService) hasBlocks() bool { return s.Blocks != nil && s.Blocks.blocks != nil }

// budget is the state of the limits of a token at now, with the window trimmed.
// Called with mu held.
func (d *blockDependencies) budget(tokenID string, perHour, maxBlocks int, now time.Time) contractapi.BlockBudget {
	if d.writes == nil {
		d.writes = map[string][]time.Time{}
	}
	writes := d.writes[tokenID]
	cut := 0
	for cut < len(writes) && now.Sub(writes[cut]) >= contractapi.BlockBudgetWindowS*time.Second {
		cut++
	}
	writes = writes[cut:]
	d.writes[tokenID] = writes
	b := contractapi.BlockBudget{WritesPerHour: perHour, WritesUsed: len(writes), MaxBlocks: maxBlocks, Running: d.agentBlocks()}
	if len(writes) > 0 {
		b.OldestWriteAgeS = int(now.Sub(writes[0]) / time.Second)
	}
	return b
}

// agentBlocks counts the blocks of agents that run now.
func (d *blockDependencies) agentBlocks() int {
	n := 0
	for _, b := range d.blocks.Running() {
		if b.Source.IsAgent() {
			n++
		}
	}
	return n
}

func (d *blockDependencies) spend(tokenID string, now time.Time) {
	d.writes[tokenID] = append(d.writes[tokenID], now)
}

package impl

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
)

// blockDependencies is what the block writes need from the gateway. nil on AgentAPIService: the
// two operations answer 404.
type blockDependencies struct {
	// blocks are those of the config that runs, nil in a build without the
	// module schild.behaviour: then the operations answer 404 too.
	blocks func() behaviour.Blocks
	mode   func() string
	// isOwn: on the allowlist, an address of this host or a trusted proxy.
	isOwn func(ip netip.Addr) bool
	// isReleased: an unblock exception of the operator runs for this client.
	isReleased func(ip netip.Addr) bool
	// NetClass of an address from the geo data ("" unknown).
	NetClass func(ip netip.Addr) string
	emit     func(id, typ string, t time.Time, data any, idx eventlog.Index)
	Incident func(in *store.Incident)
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
		blocks: s.runningBlocks,
		mode:   c.ForAgentAPI.Mode,
		isOwn: func(ip netip.Addr) bool {
			ip = ip.Unmap()
			return ip.IsValid() && c.ForAgentAPI.OwnAddresses()(netip.PrefixFrom(ip, ip.BitLen()))
		},
		isReleased: c.ForAgentAPI.Released,
		NetClass: func(ip netip.Addr) string {
			if g, ok, _ := modules.Find[geo.Geo](c.Services()); ok {
				return g.Lookup(ip).NetClass
			}
			return modules.UnknownGeo.NetClass
		},
		emit: func(id, typ string, t time.Time, data any, idx eventlog.Index) {
			c.Events.EmitWithID(id, typ, t, data, idx)
		},
		Incident: c.ForBehaviour.Incident, FlushIncidents: c.ForAgentAPI.FlushIncidents}
}

// runningBlocks is the module schild.behaviour, nil in a build without it.
func (s *AgentAPIService) runningBlocks() behaviour.Blocks {
	b, _, _ := modules.Find[behaviour.Blocks](s.core.Services()) // two are refused with their config
	return b
}

func (s *AgentAPIService) hasBlocks() bool { return s.Blocks != nil && s.Blocks.blocks() != nil }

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
	for _, b := range d.blocks().Running() {
		if strings.HasPrefix(b.Scenario, behaviour.BlockByAgent) {
			n++
		}
	}
	return n
}

func (d *blockDependencies) spend(tokenID string, now time.Time) {
	d.writes[tokenID] = append(d.writes[tokenID], now)
}

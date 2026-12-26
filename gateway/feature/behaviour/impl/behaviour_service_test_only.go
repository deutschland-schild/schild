//go:build !release

package impl

import (
	"net/netip"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
)

// What the tests of a gateway and of a group ask the module. A release build
// has none of it.

// FlushBlocks returns when the kept blocks that wait are in schild.db.
func (m *BehaviourService) FlushBlocks() { m.kept.flush() }

// BotCatalogue is what the module asks whether a bot is a false one.
func (m *BehaviourService) BotCatalogue() bots.BotMatcher { return m.forHotPath.Bots }

// SetGroupBlocksMax sets how many running blocks this gateway holds before it
// hands no further block to its group.
func (m *BehaviourService) SetGroupBlocksMax(n int64) { m.group.state.SetMaxBlocks(n) }

// GroupBlocked is the incident of the block of ip that runs here, read while no
// change of the blocks is under way.
func (m *BehaviourService) GroupBlocked(ip netip.Addr) decisions.Incident {
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	b, _ := m.Engine.ActiveBlock(ip)
	return b.Incident
}

// IncidentKnown reports whether a new block would get another number than this
// one.
func (m *BehaviourService) IncidentKnown(incident decisions.Incident) bool {
	return m.incidentKnown(incident)
}

// BlockHeld reports whether the group holds a block of the incident.
func (m *BehaviourService) BlockHeld(incident decisions.Incident) bool {
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	return m.holds(incident)
}

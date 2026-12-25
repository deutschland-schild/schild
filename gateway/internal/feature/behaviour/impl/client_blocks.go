package impl

import (
	"context"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/stored_blocks"
)

// What the dashboard and the agent API do with the blocks of clients
// (behaviour.Blocks). On a gateway of a group, what they decide holds
// groupBlocks.mu until it is stored and done: no record of the group starts
// another block of the client in between.

func (m *BehaviourService) Running() []behaviour.Block {
	out := m.Engine.RunningBlocks()
	if m.node() == nil {
		return out
	}
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	for i := range out {
		b := &out[i]
		b.Node, b.OnThisNode, _ = m.group.state.BlockNode(b.Key, b.Incident)
	}
	return out
}

func (m *BehaviourService) RunningFor(client netip.Addr) (behaviour.Block, bool) {
	return m.Engine.ActiveBlock(client)
}

func (m *BehaviourService) Kept(ctx context.Context) ([]events.ActiveBlock, error) {
	return stored_blocks.NewStoredBlocks(m.store).List(ctx)
}

func (m *BehaviourService) Set(q behaviour.NewBlock) (behaviour.Block, bool) {
	return m.Engine.SetAgentBlock(q, m.Engine.NewIncident())
}

func (m *BehaviourService) OfIncident(incident decisions.Incident) (client netip.Addr, live bool) {
	key, runs := m.Engine.IncidentKey(incident)
	if m.node() == nil {
		return key.Addr(), runs
	}
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	if !runs {
		client, _ = m.group.state.BlockClient(incident)
		return client, m.holds(incident)
	}
	return key.Addr(), true
}

// holds reports whether the group holds a block record of the incident that is
// not lifted and not over. Called with groupBlocks.mu held.
func (m *BehaviourService) holds(incident decisions.Incident) bool {
	return m.group.state.Holds(incident, m.store.LiftNoted)
}

func (m *BehaviourService) Lift(incident decisions.Incident, store func() error) (lifted bool, err error) {
	held := false
	if m.node() != nil {
		// Before the lift is stored: a lift that is noted ends the hold.
		m.group.mu.Lock()
		held = m.holds(incident)
		m.group.mu.Unlock()
	}
	if store != nil {
		if err := store(); err != nil {
			return false, err
		}
	}
	// In a group the lift counts also when no block ended on this node: the
	// group held the block, and the lift ends it where it runs.
	return m.end(incident) || held, nil
}

// end ends the running block of an incident on this node and starts the next
// block the group holds of that client.
func (m *BehaviourService) end(incident decisions.Incident) bool {
	if m.node() == nil {
		return m.Engine.LiftIncident(incident)
	}
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	key, ok := m.Engine.IncidentKey(incident)
	ended := m.Engine.LiftIncident(incident)
	if ok {
		m.startGroupBlock(key)
	}
	return ended
}

func (m *BehaviourService) LiftWithOthers(incident decisions.Incident, address string, store func(incidents []decisions.Incident) error) error {
	if m.node() == nil {
		return store(nil)
	}
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	engineKey, runs := m.Engine.IncidentKey(incident)
	key, ok := m.group.state.ResolveIncidentKey(incident, engineKey, runs, address)
	if !ok {
		return store(nil)
	}
	return m.clientBlocks(key, func(held []decisions.Incident) error {
		if err := store(held); err != nil {
			return err
		}
		for _, other := range held {
			if other != incident {
				m.Engine.LiftIncident(other)
			}
		}
		return nil
	})
}

func (m *BehaviourService) Release(client netip.Addr, store func(ended int, incidents []decisions.Incident) error) error {
	return m.withClient(client, func(held []decisions.Incident) error {
		ended, incidents := m.Engine.ReleaseIncidents(client)
		return store(ended, append(held, incidents...))
	})
}

func (m *BehaviourService) Erase(client netip.Addr, store func(incidents []decisions.Incident) error) error {
	return m.withClient(client, func(held []decisions.Incident) error {
		if err := store(held); err != nil {
			return err
		}
		m.Engine.Forget(client)
		return nil
	})
}

// withClient runs f with the incidents of the blocks the group holds of a
// client, none without a group.
func (m *BehaviourService) withClient(client netip.Addr, f func(incidents []decisions.Incident) error) error {
	key := behaviour.BlockKey(client)
	if m.node() == nil || !key.IsValid() {
		return f(nil)
	}
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	return m.clientBlocks(key, f)
}

func (m *BehaviourService) EndBlocks(own func(netip.Addr) bool) {
	if n := m.Engine.DropBlocks(own); n > 0 {
		m.core.Log.Info("behaviour blocks of allowlisted addresses ended", "blocks", n)
	}
}

// ownAt returns the test whether an address is an own one of the operator at
// now, always false in a build without the allowlist.
func (m *BehaviourService) ownAt(now time.Time) func(netip.Addr) bool {
	return func(ip netip.Addr) bool {
		level := m.allowlist.Lookup(ip, "", now).Level
		return !level.IsZero()
	}
}

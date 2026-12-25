package impl

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/group_blocks"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// The blocks of a group (contracts/cluster.md section 5, ADR-0010): a block is
// one record under its incident number, written by the node that decided
// it, and what ends a block before its time is a record of class lifts.
// Two blocks of one client are two records and never touch each other.
//
// The package group_blocks decides, this file carries it out: in the records of the
// group, in the engine and in schild.db.

// groupBlocks is what this node knows of the blocks of its group. mu is held by
// whoever decides about a client: a record that arrives, the round, a release.
type groupBlocks struct {
	joined atomic.Bool
	// round is held for one round: at a reload two configs have the loop.
	round sync.Mutex
	mu    sync.Mutex
	state group_blocks.State
}

func blockOf(b *group_blocks.Block) behaviour.Block {
	return behaviour.Block{
		Key:      b.Key,
		Source:   b.Source,
		Since:    b.Since,
		Until:    b.Until,
		Level:    b.Level,
		Incident: b.Incident,
		EventID:  b.EventID,
		NetClass: b.NetClass,
		Duration: b.Duration,
		Taken:    !b.Self,
	}
}

// JoinGroup also runs the first round, before the mesh runs: what the node kept
// over its restart and must not run (a block that was lifted, a block of another
// node it holds no record of) ends before a request meets it.
func (m *BehaviourService) JoinGroup() {
	g := &m.group
	g.mu.Lock()
	g.state.Reset()
	g.mu.Unlock()
	g.joined.Store(true)
	m.Engine.KnownIncidents(m.incidentKnown)
	if n, _ := m.applyGroupBlocks(); n > 0 {
		m.core.Log.Info("cluster: blocks of the group applied at start", "blocks", n)
	}
	m.publishGroupBlocks()
}

// node are the records of the group, nil when this gateway shares no blocks.
func (m *BehaviourService) node() cluster.GroupRecords {
	if !m.group.joined.Load() || m.cluster == nil {
		return nil
	}
	return m.cluster.Records()
}

// groupLifted reports whether the group holds a lift of the incident: a record
// of class lifts under its incident. It reads the store of the node and takes
// no lock of the app.
func (m *BehaviourService) groupLifted(incident decisions.Incident) bool {
	r, err := m.node().Get(contract.ClassLifts, incident.String())
	return err == nil && r != nil
}

// erasedBefore reports whether the group erased the client and a block from
// since is covered by that erasure.
func (m *BehaviourService) erasedBefore(key behaviour_engine.Key, since time.Time) bool {
	return m.group.state.ErasedBefore(key, since)
}

// RefuseBlock keeps a block record out of the store that a lift or an
// erasure of the group ended: handed over later, or with a later clock, it
// does not bring the block back (cluster.Node.Refuse).
func (m *BehaviourService) RefuseBlock(rec *contract.Record) bool {
	return m.group.state.ShouldRefuse(rec, m.node().ID(), m.groupLifted)
}

// dropGroupBlock removes the record of a block from the store of the node.
func (m *BehaviourService) dropGroupBlock(b *group_blocks.Block) {
	if err := m.node().Drop(contract.ClassIncidentBlocks, b.Incident.String()); err != nil {
		ratelog.Warn(m.core.Log, "cluster: the record of a block that ended is not dropped; it leaves at the end of the block", "err", err)
	}
}

// holdGroupBlock takes the block of a record into what this node holds and
// names its client. Called with groupBlocks.mu held.
func (m *BehaviourService) holdGroupBlock(rec *contract.Record, lifted func(decisions.Incident) bool) (behaviour_engine.Key, bool) {
	var liftNoted func(decisions.Incident) bool
	var tryLiftReleased func(*group_blocks.Block) bool
	if m.store != nil {
		liftNoted = m.store.LiftNoted
		tryLiftReleased = m.liftReleased
	}
	dec := m.group.state.Hold(rec, m.node().ID(), group_blocks.HoldOptions{
		Lifted:          lifted,
		LiftNoted:       liftNoted,
		TryLiftReleased: tryLiftReleased,
	})
	switch dec.Action {
	case group_blocks.HoldIgnore:
		return behaviour_engine.Key{}, false
	case group_blocks.HoldDropAndLift:
		m.dropGroupBlock(dec.Block)
		m.Engine.LiftIncident(dec.Block.Incident)
		return dec.Block.Key, true
	case group_blocks.HoldDropAndForget:
		m.dropGroupBlock(dec.Block)
		if run, runs := m.Engine.ActiveBlock(dec.Block.Key.Addr()); runs && run.Incident == dec.Block.Incident {
			m.Engine.Forget(dec.Block.Key.Addr())
		}
		return dec.Block.Key, true
	case group_blocks.HoldStored:
		if dec.NewForeign {
			m.noteGroupIncident(dec.Block)
		}
		return dec.Block.Key, true
	default:
		return behaviour_engine.Key{}, false
	}
}

// liftReleased notes the lift of a block that a release on this node covers
// (holdGroupBlock), with its audit entry, in one transaction; the round
// writes it to the group. It reports whether the lift is noted: when not,
// the block is held as any other, and "Freigeben" on it lifts it.
func (m *BehaviourService) liftReleased(b *group_blocks.Block) bool {
	if m.store == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	incident := b.Incident
	// The incident with the record, so the lift marks it unblocked here.
	m.noteGroupIncident(b)
	err := m.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		if err := stored_events.LiftIncidents(ctx, m.store, m.group.state.Now(), incident); err != nil {
			return err
		}
		rec.Add(audit_log.AuditEntry{Action: "block.lift", Operation: "system:release", Actor: audit_log.System(), Subject: incident.String(), Incident: incident,
			Before: map[string]any{"client": b.Key.Addr().String()}})
		return nil
	})
	if err != nil {
		ratelog.Warn(m.core.Log, "cluster: the lift of a block from before a release is not noted; the block is held and can be released", "err", err)
		return false
	}
	return m.store.LiftNoted(incident)
}

// startGroupBlock starts a block of the client when none runs here: of the
// blocks held that are not over, the one with the latest end. Called with
// groupBlocks.mu held; it reports whether a block started.
func (m *BehaviourService) startGroupBlock(key behaviour_engine.Key) bool {
	if _, runs := m.Engine.ActiveBlock(key.Addr()); runs {
		return false
	}
	if m.core.Settings.Mode() == config.ModeObserve {
		return false
	}
	g := &m.group
	if m.ownAt(g.state.Now())(key.Addr()) {
		return false
	}
	next := g.state.SelectToStart(key, group_blocks.StartOptions{
		LiftNoted:    m.store.LiftNoted,
		HasException: m.released.Has,
	})
	if next == nil || !m.Engine.ApplyBlock(blockOf(next)) {
		return false // none to start, or a block of this client started meanwhile
	}
	// A release that comes in this moment ends the block when it has the
	// lock (end, clientBlocks): it notes its lift before.
	if f := TestBlockRuns.Load(); f != nil {
		// Without the lock, as a person's release comes: it takes it.
		g.mu.Unlock()
		(*f)(m.core, next.Incident)
		g.mu.Lock()
	}
	return true
}

// noteGroupIncident stores the incident of a block another node set, from
// what the block's record says.
func (m *BehaviourService) noteGroupIncident(b *group_blocks.Block) {
	if m.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	in := &stored_events.Incident{Incident: b.Incident, EventID: b.EventID, Time: b.Since, IP: b.Key.Addr().String(), Status: "blocked",
		Sources: []decisions.Source{b.Source}}
	// Another node's incident: no news of this node (store.OwnGen).
	if err := stored_events.InsertIncident(store.Foreign(ctx), m.store, in); err != nil {
		ratelog.Warn(m.core.Log, "cluster: incident of a block of another node not stored; it follows with that node's events", "err", err)
	}
}

func (m *BehaviourService) TakeAllBlocks() { _, _ = m.applyGroupBlocks() }

// applyGroupBlocks applies the blocks this node holds a record of, minus
// those a lift or an erasure ended, and returns how many it holds then, and
// whether it read them.
func (m *BehaviourService) applyGroupBlocks() (int, bool) {
	node := m.node()
	g := &m.group
	if recs, err := node.State(contract.ClassErasure); err == nil {
		for _, rec := range recs {
			if e, err := contract.DecodeErasure(rec); err == nil {
				if ip, err := netip.ParseAddr(e.IP); err == nil {
					g.state.NoteErasedRecord(ip, rec)
				}
			}
		}
	}
	// Read under the lock: a lift that arrives meanwhile waits, and finds
	// the block it ends held.
	g.mu.Lock()
	defer g.mu.Unlock()
	lifts, err1 := node.State(contract.ClassLifts)
	blocks, err2 := node.State(contract.ClassIncidentBlocks)
	for _, err := range []error{err1, err2} {
		if err != nil {
			ratelog.Warn(m.core.Log, "cluster: blocks of the group not read; the next round reads them", "err", err)
			return 0, false
		}
	}
	for _, rec := range lifts {
		g.state.NoteLiftRecord(rec)
	}
	clients := map[behaviour_engine.Key]bool{}
	for _, rec := range blocks {
		if key, ok := m.holdGroupBlock(rec, g.state.IsLifted); ok {
			clients[key] = true
		}
	}
	for key := range clients {
		m.startGroupBlock(key)
	}
	g.state.MarkRead()
	return g.state.HeldCount(), true
}

func (m *BehaviourService) TakeBlock(rec *contract.Record) {
	g := &m.group
	g.mu.Lock()
	defer g.mu.Unlock()
	if key, ok := m.holdGroupBlock(rec, m.groupLifted); ok {
		m.startGroupBlock(key)
	}
}

func (m *BehaviourService) TakeLift(rec *contract.Record) {
	if _, err := contract.DecodeIncidentLift(rec); err != nil {
		return
	}
	g := &m.group
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state.NoteLiftRecord(rec)
	m.liftGroupBlock(decisions.IncidentOfRecord(rec.ID))
}

// liftGroupBlock ends the block of an incident whose lift the group holds.
// Called with groupBlocks.mu held.
func (m *BehaviourService) liftGroupBlock(incident decisions.Incident) {
	g := &m.group
	key, ok := m.Engine.IncidentKey(incident)
	b := g.state.Remove(incident)
	if b != nil {
		m.dropGroupBlock(b)
		key, ok = b.Key, true
	} else if err := m.node().Drop(contract.ClassIncidentBlocks, incident.String()); err != nil {
		ratelog.Warn(m.core.Log, "cluster: the record of a lifted block is not dropped; it leaves at the end of the block", "err", err)
	}
	own := b != nil && b.Self
	if run, runs := m.Engine.ActiveBlock(key.Addr()); b == nil && ok && runs && run.Incident == incident {
		own = !run.Taken
	}
	m.Engine.LiftIncident(incident)
	m.kept.queue(blockOp{ended: incident, endedAt: g.state.Now().UTC(), foreign: !own})
	if ok {
		m.startGroupBlock(key)
	}
}

func (m *BehaviourService) TakeErasure(ip netip.Addr, rec *contract.Record) {
	g := &m.group
	key, ok := g.state.NoteErasedRecord(ip, rec)
	if !ok {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, b := range g.state.ApplyErasure(key) {
		m.dropGroupBlock(b)
	}
	later, runs := m.Engine.ActiveBlock(ip)
	m.Engine.Forget(ip)
	if runs && !g.state.ErasedBefore(key, later.Since) {
		m.Engine.ApplyBlock(later)
	}
	m.startGroupBlock(key)
}

// clientBlocks runs f with the incidents of the blocks held for a client.
// Called with groupBlocks.mu held.
func (m *BehaviourService) clientBlocks(key behaviour_engine.Key, f func(incidents []decisions.Incident) error) error {
	g := &m.group
	var activeIncident decisions.Incident
	if run, runs := m.Engine.ActiveBlock(key.Addr()); runs {
		activeIncident = run.Incident
	}
	out := g.state.ClientIncidents(key, activeIncident)
	hook := TestClientBlocks.Load()
	if hook != nil {
		(*hook)(m.core, false)
	}
	err := f(out)
	if err == nil {
		// The release or the erasure is made: it covers the blocks of
		// this client from before, also one whose record comes later.
		g.state.NoteReleased(key)
	}
	if hook != nil {
		(*hook)(m.core, true)
	}
	return err
}

// incidentKnown reports whether this node holds a block record or a lift
// of the number, or owes the group a lift of it. Lock-free on the hot path.
func (s *BehaviourState) incidentKnown(incident decisions.Incident) bool {
	return s.group.state.IncidentKnown(incident) || s.kept.store.LiftNoted(incident)
}

// publishGroupBlocks is the round of the blocks, four times a second.
func (m *BehaviourService) publishGroupBlocks() {
	node := m.node()
	if node == nil {
		return
	}
	m.group.round.Lock()
	defer m.group.round.Unlock()
	g := &m.group
	g.mu.Lock()
	read := g.state.Read()
	g.mu.Unlock()
	if !read {
		if _, read = m.applyGroupBlocks(); !read {
			return
		}
	}
	m.publishGroupLifts()
	if node.Removed() {
		return
	}
	// The blocks that run are read under the lock, not before it: a block
	// of another node that arrived in between would be missing from them
	// and started a second time.
	g.mu.Lock()
	defer g.mu.Unlock()
	plan := g.state.Reconcile(group_blocks.ReconcileOptions{
		NodeName:         node.Name(),
		ObserveMode:      m.core.Settings.Mode() == config.ModeObserve,
		LiftsWaiting:     m.store.LiftsWaiting(),
		LiftNoted:        m.store.LiftNoted,
		HasAnyExceptions: m.released.Any(),
		HasException:     m.released.Has,
		Running:          m.Engine.RunningBlocks(),
	})
	for _, key := range plan.ForgetKeys {
		m.Engine.Forget(key.Addr())
	}
	for _, incident := range plan.LiftIncidents {
		m.Engine.LiftIncident(incident)
	}
	for _, incident := range plan.DropIncidents {
		m.Engine.DropIncident(incident)
	}
	for _, cand := range plan.Publish {
		blk := cand.Record
		if _, err := node.Publish(contract.ClassIncidentBlocks, cand.Block.Incident.String(), &blk, false, cand.Block.Until); err != nil {
			ratelog.Warn(m.core.Log, "cluster: block not handed to the group (it runs on this node)", "err", err)
			continue
		}
		g.state.Put(cand.Block)
	}
	if len(plan.StartClients) == 0 {
		return
	}
	fits := m.Engine.BlockRoom()
	started := 0
	for _, key := range plan.StartClients {
		if fits(key) && m.startGroupBlock(key) {
			if started++; started >= group_blocks.StartsPerTick {
				break
			}
		}
	}
}

// publishGroupLifts writes the lifts noted in schild.db to the group
// (store/outbox.go).
func (m *BehaviourService) publishGroupLifts() {
	if !m.store.LiftsWaiting() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lifts, err := m.store.WaitingLifts(ctx, group_blocks.LiftsPerTick)
	if err != nil {
		ratelog.Warn(m.core.Log, "cluster: the lifts that wait for the group are not read", "err", err)
		return
	}
	for _, l := range lifts {
		// One lift that fails does not hold the others back.
		if !group_blocks.ValidLiftID(l.Incident) {
			m.core.Log.Warn("cluster: a lift is noted under a number that is no incident number; no node would take its record, so it is dropped", "incident", l.Incident)
		} else if err := m.writeGroupLift(l); err != nil {
			ratelog.Warn(m.core.Log, "cluster: lift not handed to the group; it is tried again", "err", err)
			continue
		}
		if err := m.store.LiftWritten(ctx, l.Incident); err != nil {
			ratelog.Warn(m.core.Log, "cluster: a lift handed to the group stays noted and is written again", "err", err)
		}
	}
}

// writeGroupLift writes one lift to the group and ends its block here as a
// lift of another node does.
func (m *BehaviourService) writeGroupLift(l store.Lift) error {
	node := m.node()
	expires := group_blocks.LiftExpires(l.At)
	if !node.Removed() && expires.After(m.group.state.Now()) {
		if f := TestLiftWrite.Load(); f != nil {
			if err := (*f)(m.core, l.Incident); err != nil {
				return err
			}
		}
		held, err := node.Get(contract.ClassLifts, l.Incident.String())
		if err != nil {
			return err
		}
		if held == nil {
			if _, err := node.Publish(contract.ClassLifts, l.Incident.String(), &contract.IncidentLift{Node: node.Name()}, false, expires); err != nil {
				return err
			}
		}
	}
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	m.group.state.NoteLift(l.Incident, expires)
	m.liftGroupBlock(l.Incident)
	return nil
}

// GroupBlockCount counts those that are not lifted and not over.
func (m *BehaviourService) GroupBlockCount() int {
	m.group.mu.Lock()
	defer m.group.mu.Unlock()
	return m.group.state.HeldCount()
}

// GroupBlocks reads the records and not what is held: a lifted block has left
// the store.
func (m *BehaviourService) GroupBlocks(now time.Time) (incidents []decisions.Incident, ends time.Time) {
	node := m.node()
	if node == nil {
		return nil, ends
	}
	recs, err := node.State(contract.ClassIncidentBlocks)
	if err != nil {
		return nil, ends
	}
	return group_blocks.HashedBlocks(recs, node.ID(), now)
}

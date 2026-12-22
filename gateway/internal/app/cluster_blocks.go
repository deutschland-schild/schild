package app

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blockrules"
)

// The blocks of a group (contracts/cluster.md section 5, ADR-0010): a block is
// one record under its incident number, written by the node that decided
// it, and what ends a block before its time is a record of class lifts.
// Two blocks of one client are two records and never touch each other.
//
// The pure decision and reconciliation rules live in internal/feature/blockrules.
// This file adapts those rules to the cluster store, the behaviour engine,
// SQLite outbox/incidents, and the dashboard/agent callbacks.

// groupBlocks serializes mutations of blockrules.State across cluster sync,
// periodic reconciliation, and operator releases/erasures.
type groupBlocks struct {
	mu    sync.Mutex
	state blockrules.State
}

// testBlockRuns, in tests, runs right after a block of a record started here.
var testBlockRuns atomic.Pointer[func(a *App, incident string)]

// testLiftWrite, in tests, runs before a lift is written to the group; its
// error is the error of the write.
var testLiftWrite atomic.Pointer[func(a *App, incident string) error]

// testClientBlocks, in tests, runs in clientBlocks under the lock of the
// blocks: after the blocks of the client were read and before the release,
// the erasure or the unblock acts (done false), and after it acted (done
// true).
var testClientBlocks atomic.Pointer[func(a *App, done bool)]

func blockInfoOf(b *blockrules.Block) behaviour.BlockInfo {
	return behaviour.BlockInfo{
		Scenario: b.Scenario,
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

// startGroupBlocks wires the blocks of the group into the node and applies
// what the node holds. Called before the mesh runs.
func (a *App) startGroupBlocks(ctx context.Context) {
	node := a.Cluster
	g := &a.groupBlocks
	g.mu.Lock()
	g.state.Reset()
	g.mu.Unlock()
	a.Behaviour.KnownIncidents(a.incidentKnown)
	a.Dashboard.ClientBlocks, a.Dashboard.LiftIncident, a.Dashboard.BlockHeld = a.withClientBlocks, a.endIncident, a.groupHolds
	a.Dashboard.IncidentBlocks, a.Dashboard.BlockClient = a.withIncidentBlocks, a.blockClient
	node.Refuse(contract.ClassIncidentBlocks, a.refuseGroupBlock)
	node.On(contract.ClassIncidentBlocks, a.applyGroupBlock)
	node.On(contract.ClassLifts, a.applyGroupLift)
	if n, _ := a.applyGroupBlocks(); n > 0 {
		a.log.Info("cluster: blocks of the group applied at start", "blocks", n)
	}
	// The first round before the mesh runs: what the node kept over its
	// restart and must not run (a block that was lifted, a block of another
	// node it holds no record of) ends before a request meets it.
	a.publishGroupBlocks()
	a.goLoop(ctx, "cluster-blocks", tick(250*time.Millisecond, a.publishGroupBlocks))
}

// groupLifted reports whether the group holds a lift of the incident: a record
// of class lifts under its incident. It reads the store of the node and takes
// no lock of the app.
func (a *App) groupLifted(incident string) bool {
	r, err := a.Cluster.Get(contract.ClassLifts, incident)
	return err == nil && r != nil
}

// erasedBefore reports whether the group erased the client and a block from
// since is covered by that erasure.
func (a *App) erasedBefore(key behaviour.Key, since time.Time) bool {
	return a.groupBlocks.state.ErasedBefore(key, since)
}

// refuseGroupBlock keeps a block record out of the store that a lift or an
// erasure of the group ended: handed over later, or with a later clock, it
// does not bring the block back (cluster.Node.Refuse).
func (a *App) refuseGroupBlock(rec *contract.Record) bool {
	return a.groupBlocks.state.ShouldRefuse(rec, a.Cluster.ID(), a.groupLifted)
}

// dropGroupBlock removes the record of a block from the store of the node.
func (a *App) dropGroupBlock(b *blockrules.Block) {
	if err := a.Cluster.Drop(contract.ClassIncidentBlocks, b.Incident); err != nil {
		ratelog.Warn(a.log, "cluster: the record of a block that ended is not dropped; it leaves at the end of the block", "err", err)
	}
}

// holdGroupBlock takes the block of a record into what this node holds and
// names its client. Called with groupBlocks.mu held.
func (a *App) holdGroupBlock(rec *contract.Record, lifted func(string) bool) (behaviour.Key, bool) {
	var liftNoted func(string) bool
	var tryLiftReleased func(*blockrules.Block) bool
	if a.Store != nil {
		liftNoted = a.Store.LiftNoted
		tryLiftReleased = a.liftReleased
	}
	dec := a.groupBlocks.state.Hold(rec, a.Cluster.ID(), blockrules.HoldOptions{
		Lifted:          lifted,
		LiftNoted:       liftNoted,
		TryLiftReleased: tryLiftReleased,
	})
	switch dec.Action {
	case blockrules.HoldIgnore:
		return behaviour.Key{}, false
	case blockrules.HoldDropAndLift:
		a.dropGroupBlock(dec.Block)
		a.Behaviour.LiftIncident(dec.Block.Incident)
		return dec.Block.Key, true
	case blockrules.HoldDropAndForget:
		a.dropGroupBlock(dec.Block)
		if run, runs := a.Behaviour.ActiveBlock(dec.Block.Key.Addr()); runs && run.Incident == dec.Block.Incident {
			a.Behaviour.Forget(dec.Block.Key.Addr())
		}
		return dec.Block.Key, true
	case blockrules.HoldStored:
		if dec.NewForeign {
			a.noteGroupIncident(dec.Block)
		}
		return dec.Block.Key, true
	default:
		return behaviour.Key{}, false
	}
}

// liftReleased notes the lift of a block that a release on this node covers
// (holdGroupBlock), with its audit entry, in one transaction; the round
// writes it to the group. It reports whether the lift is noted: when not,
// the block is held as any other, and "Freigeben" on it lifts it.
func (a *App) liftReleased(b *blockrules.Block) bool {
	if a.Store == nil || a.Audit == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	incident := b.Incident
	// The incident with the record, so the lift marks it unblocked here.
	a.noteGroupIncident(b)
	err := a.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		if err := a.Store.NoteLifts(ctx, a.groupBlocks.state.Now(), incident); err != nil {
			return err
		}
		rec.Add(auditlog.Entry{Action: "block.lift", Operation: "system:release", Actor: auditlog.System(), Subject: incident, Incident: incident,
			Before: map[string]any{"client": b.Key.Addr().String()}})
		return nil
	})
	if err != nil {
		ratelog.Warn(a.log, "cluster: the lift of a block from before a release is not noted; the block is held and can be released", "err", err)
		return false
	}
	return a.Store.LiftNoted(incident)
}

// startGroupBlock starts a block of the client when none runs here: of the
// blocks held that are not over, the one with the latest end. Called with
// groupBlocks.mu held; it reports whether a block started.
func (a *App) startGroupBlock(key behaviour.Key) bool {
	if _, runs := a.Behaviour.ActiveBlock(key.Addr()); runs {
		return false
	}
	if a.Config().Mode == config.ModeObserve {
		return false
	}
	g := &a.groupBlocks
	if lvl, _ := a.Allow.Match(key.Addr(), g.state.Now()); lvl != "" {
		return false
	}
	next := g.state.SelectToStart(key, blockrules.StartOptions{
		LiftNoted:    a.Store.LiftNoted,
		HasException: a.Gate.Exceptions.Has,
	})
	if next == nil || !a.Behaviour.ApplyBlock(next.Key, next.Bits, blockInfoOf(next)) {
		return false // none to start, or a block of this client started meanwhile
	}
	// A release that comes in this moment ends the block when it has the
	// lock (endIncident, withClientBlocks): it notes its lift before.
	if f := testBlockRuns.Load(); f != nil {
		// Without the lock, as a person's release comes: it takes it.
		g.mu.Unlock()
		(*f)(a, next.Incident)
		g.mu.Lock()
	}
	return true
}

// noteGroupIncident stores the incident of a block another node set, from
// what the block's record says.
func (a *App) noteGroupIncident(b *blockrules.Block) {
	if a.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	in := &store.Incident{Incident: b.Incident, EventID: b.EventID, Time: b.Since, IP: b.Key.Addr().String(), Status: "blocked",
		Sources: []string{blockrules.BlockSource(b.Scenario)}}
	// Another node's incident: no news of this node (store.OwnGen).
	if err := a.Store.InsertIncident(store.Foreign(ctx), in); err != nil {
		ratelog.Warn(a.log, "cluster: incident of a block of another node not stored; it follows with that node's events", "err", err)
	}
}

// applyGroupBlocks applies the blocks this node holds a record of, minus
// those a lift or an erasure ended, and returns how many it holds then, and
// whether it read them.
func (a *App) applyGroupBlocks() (int, bool) {
	node := a.Cluster
	g := &a.groupBlocks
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
			ratelog.Warn(a.log, "cluster: blocks of the group not read; the next round reads them", "err", err)
			return 0, false
		}
	}
	for _, rec := range lifts {
		g.state.NoteLiftRecord(rec.ID, rec)
	}
	clients := map[behaviour.Key]bool{}
	for _, rec := range blocks {
		if key, ok := a.holdGroupBlock(rec, g.state.IsLifted); ok {
			clients[key] = true
		}
	}
	for key := range clients {
		a.startGroupBlock(key)
	}
	g.state.MarkRead()
	return g.state.HeldCount(), true
}

// applyGroupBlock takes the block record of another node.
func (a *App) applyGroupBlock(rec *contract.Record) {
	g := &a.groupBlocks
	g.mu.Lock()
	defer g.mu.Unlock()
	if key, ok := a.holdGroupBlock(rec, a.groupLifted); ok {
		a.startGroupBlock(key)
	}
}

// applyGroupLift takes the lift another node wrote.
func (a *App) applyGroupLift(rec *contract.Record) {
	if _, err := contract.DecodeIncidentLift(rec); err != nil {
		return
	}
	g := &a.groupBlocks
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state.NoteLiftRecord(rec.ID, rec)
	a.liftGroupBlock(rec.ID)
}

// liftGroupBlock ends the block of an incident whose lift the group holds.
// Called with groupBlocks.mu held.
func (a *App) liftGroupBlock(incident string) {
	g := &a.groupBlocks
	key, ok := a.Behaviour.IncidentKey(incident)
	b := g.state.Remove(incident)
	if b != nil {
		a.dropGroupBlock(b)
		key, ok = b.Key, true
	} else if err := a.Cluster.Drop(contract.ClassIncidentBlocks, incident); err != nil {
		ratelog.Warn(a.log, "cluster: the record of a lifted block is not dropped; it leaves at the end of the block", "err", err)
	}
	own := b != nil && b.Self
	if run, runs := a.Behaviour.ActiveBlock(key.Addr()); b == nil && ok && runs && run.Incident == incident {
		own = !run.Taken
	}
	a.Behaviour.LiftIncident(incident)
	a.queueBlockOp(blockOp{ended: incident, endedAt: g.state.Now().UTC(), foreign: !own})
	if ok {
		a.startGroupBlock(key)
	}
}

// endIncident ends the running block of an incident on this node and starts
// the next block the group holds of that client.
func (a *App) endIncident(incident string) bool {
	if a.Cluster == nil {
		return a.Behaviour.LiftIncident(incident)
	}
	g := &a.groupBlocks
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := a.Behaviour.IncidentKey(incident)
	ended := a.Behaviour.LiftIncident(incident)
	if ok {
		a.startGroupBlock(key)
	}
	return ended
}

// groupHolds reports whether the group holds a block record of the incident
// that is not lifted and not over.
func (a *App) groupHolds(incident string) bool {
	g := &a.groupBlocks
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state.Holds(incident, a.Store.LiftNoted)
}

// blockClient is the client of the block record the group holds of an
// incident.
func (a *App) blockClient(incident string) (netip.Addr, bool) {
	g := &a.groupBlocks
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state.BlockClient(incident)
}

// eraseGroupBlocks applies the erasure record of a client to its blocks.
func (a *App) eraseGroupBlocks(ip netip.Addr, rec *contract.Record) {
	g := &a.groupBlocks
	key, ok := g.state.NoteErasedRecord(ip, rec)
	if !ok {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, b := range g.state.ApplyErasure(key) {
		a.dropGroupBlock(b)
	}
	later, runs := a.Behaviour.ActiveBlock(ip)
	a.Behaviour.Forget(ip)
	if runs && !g.state.ErasedBefore(key, later.Since) {
		a.Behaviour.ApplyBlock(key, key.Bits(), later)
	}
	a.startGroupBlock(key)
}

// withClientBlocks runs f with the incidents of the blocks this node holds
// for the client of ip, holding groupBlocks.mu throughout.
func (a *App) withClientBlocks(ip netip.Addr, f func(incidents []string) error) error {
	key, _ := behaviour.KeyOf(ip)
	if !key.IsValid() {
		return f(nil)
	}
	g := &a.groupBlocks
	g.mu.Lock()
	defer g.mu.Unlock()
	return a.clientBlocks(key, f)
}

// withIncidentBlocks is withClientBlocks for "Freigeben" of an incident.
func (a *App) withIncidentBlocks(incident, stored string, f func(incidents []string) error) error {
	g := &a.groupBlocks
	g.mu.Lock()
	defer g.mu.Unlock()
	engineKey, engineOK := a.Behaviour.IncidentKey(incident)
	key, ok := g.state.ResolveIncidentKey(incident, engineKey, engineOK, stored)
	if !ok {
		return f(nil)
	}
	return a.clientBlocks(key, f)
}

// clientBlocks runs f with the incidents of the blocks held for a client.
// Called with groupBlocks.mu held.
func (a *App) clientBlocks(key behaviour.Key, f func(incidents []string) error) error {
	g := &a.groupBlocks
	var activeIncident string
	if run, runs := a.Behaviour.ActiveBlock(key.Addr()); runs {
		activeIncident = run.Incident
	}
	out := g.state.ClientIncidents(key, activeIncident)
	hook := testClientBlocks.Load()
	if hook != nil {
		(*hook)(a, false)
	}
	err := f(out)
	if err == nil {
		// The release or the erasure is made: it covers the blocks of
		// this client from before, also one whose record comes later.
		g.state.NoteReleased(key)
	}
	if hook != nil {
		(*hook)(a, true)
	}
	return err
}

// incidentKnown reports whether this node holds a block record or a lift
// of the number, or owes the group a lift of it. Lock-free on the hot path.
func (a *App) incidentKnown(incident string) bool {
	if a.groupBlocks.state.IncidentKnown(incident) {
		return true
	}
	return a.Store.LiftNoted(incident)
}

// publishGroupBlocks is the round of the blocks, four times a second.
func (a *App) publishGroupBlocks() {
	node := a.Cluster
	if node == nil {
		return
	}
	g := &a.groupBlocks
	g.mu.Lock()
	read := g.state.Read()
	g.mu.Unlock()
	if !read {
		if _, read = a.applyGroupBlocks(); !read {
			return
		}
	}
	a.publishGroupLifts()
	if node.Removed() {
		return
	}
	// The blocks that run are read under the lock, not before it: a block
	// of another node that arrived in between would be missing from them
	// and started a second time.
	g.mu.Lock()
	defer g.mu.Unlock()
	runningRaw := a.Behaviour.RunningBlocks()
	running := make([]blockrules.RunningBlock, len(runningRaw))
	for i, rb := range runningRaw {
		running[i] = blockrules.RunningBlock{
			Key:      rb.Key,
			Bits:     rb.Key.Bits(),
			Scenario: rb.Scenario,
			Since:    rb.Since,
			Until:    rb.Until,
			Level:    rb.Level,
			Incident: rb.Incident,
			EventID:  rb.EventID,
			NetClass: rb.NetClass,
			Duration: rb.Duration,
			Taken:    rb.Taken,
		}
	}
	plan := g.state.Reconcile(blockrules.ReconcileOptions{
		NodeName:         node.Name(),
		ObserveMode:      a.Config().Mode == config.ModeObserve,
		LiftsWaiting:     a.Store.LiftsWaiting(),
		LiftNoted:        a.Store.LiftNoted,
		HasAnyExceptions: a.Gate.Exceptions.Any(),
		HasException:     a.Gate.Exceptions.Has,
		Running:          running,
	})
	for _, key := range plan.ForgetKeys {
		a.Behaviour.Forget(key.Addr())
	}
	for _, incident := range plan.LiftIncidents {
		a.Behaviour.LiftIncident(incident)
	}
	for _, incident := range plan.DropIncidents {
		a.Behaviour.DropIncident(incident)
	}
	for _, cand := range plan.Publish {
		blk := cand.Record
		if _, err := node.Publish(contract.ClassIncidentBlocks, cand.Block.Incident, &blk, false, cand.Block.Until); err != nil {
			ratelog.Warn(a.log, "cluster: block not handed to the group (it runs on this node)", "err", err)
			continue
		}
		g.state.Put(cand.Block)
	}
	if len(plan.StartClients) == 0 {
		return
	}
	fits := a.Behaviour.BlockRoom()
	started := 0
	for _, key := range plan.StartClients {
		if fits(key) && a.startGroupBlock(key) {
			if started++; started >= blockrules.StartsPerTick {
				break
			}
		}
	}
}

// publishGroupLifts writes the lifts noted in schild.db to the group
// (store/outbox.go).
func (a *App) publishGroupLifts() {
	if !a.Store.LiftsWaiting() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lifts, err := a.Store.WaitingLifts(ctx, blockrules.LiftsPerTick)
	if err != nil {
		ratelog.Warn(a.log, "cluster: the lifts that wait for the group are not read", "err", err)
		return
	}
	for _, l := range lifts {
		// One lift that fails does not hold the others back.
		if !blockrules.ValidLiftID(l.Incident) {
			a.log.Warn("cluster: a lift is noted under a number that is no incident number; no node would take its record, so it is dropped", "incident", l.Incident)
		} else if err := a.writeGroupLift(l); err != nil {
			ratelog.Warn(a.log, "cluster: lift not handed to the group; it is tried again", "err", err)
			continue
		}
		if err := a.Store.LiftWritten(ctx, l.Incident); err != nil {
			ratelog.Warn(a.log, "cluster: a lift handed to the group stays noted and is written again", "err", err)
		}
	}
}

// writeGroupLift writes one lift to the group and ends its block here as a
// lift of another node does.
func (a *App) writeGroupLift(l store.Lift) error {
	node := a.Cluster
	expires := blockrules.LiftExpires(l.At)
	if !node.Removed() && expires.After(a.groupBlocks.state.Now()) {
		if f := testLiftWrite.Load(); f != nil {
			if err := (*f)(a, l.Incident); err != nil {
				return err
			}
		}
		held, err := node.Get(contract.ClassLifts, l.Incident)
		if err != nil {
			return err
		}
		if held == nil {
			if _, err := node.Publish(contract.ClassLifts, l.Incident, &contract.IncidentLift{Node: node.Name()}, false, expires); err != nil {
				return err
			}
		}
	}
	a.groupBlocks.mu.Lock()
	defer a.groupBlocks.mu.Unlock()
	a.groupBlocks.state.NoteLift(l.Incident, expires)
	a.liftGroupBlock(l.Incident)
	return nil
}

// blockNode names the node that decided the block of a client, as the
// group's record says: its name, and whether it is this node.
func (a *App) blockNode(key behaviour.Key, incident string) (name string, self, ok bool) {
	a.groupBlocks.mu.Lock()
	defer a.groupBlocks.mu.Unlock()
	return a.groupBlocks.state.BlockNode(key, incident)
}

// groupBlockCount is how many blocks of the group this node holds that are
// not lifted and not over.
func (a *App) groupBlockCount() int {
	a.groupBlocks.mu.Lock()
	defer a.groupBlocks.mu.Unlock()
	return a.groupBlocks.state.HeldCount()
}

package internal

import (
	"context"
	"errors"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/internal/mesh"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// The loop of the shared things looks four times a second and works only
// when there is something to do: the store of this node changed (a setting
// made here, or by a command on the host that writes into the same file), a
// record of another node arrived, a repair was asked for, the node came in
// step, or a round left work over. Otherwise it reads nothing; an idle node
// used to read every shared value four times a second. After sharedSafety
// it works once all the same, so a signal that was missed cannot stall it.
const sharedLookEvery = 250 * time.Millisecond

var sharedSafety = 15 * time.Second

// entryTombstoneKeep is how long the record of a removed entry stays. A
// node that was not in step for longer takes the group's state anew
// (mesh.Node.TakesGroupState, takeGroupThing).
const entryTombstoneKeep = mesh.EntryTombstoneKeep

// removedSuffix ends the name of a row of the table replaced that stands for
// a removal this node made and gave up for the group's value. The row holds
// no value.
const removedSuffix = " (removed)"

// maxEntryPublishes bounds the entries of one thing a node hands over per
// round; the rest follows with the next.
const maxEntryPublishes = 500

// syncShared brings every shared thing in step with the group: it puts the
// entries other nodes changed into the value, and publishes the entries
// that changed on this node.
func (s *ClusterState) syncShared(ctx context.Context) {
	node := s.node
	if node.Removed() {
		return
	}
	// The look comes before the reading: what is written while this round
	// reads is seen by the next look.
	if s.storeWatch == nil || s.storeWatch.Changed(ctx) {
		s.stateGen.Add(1)
		s.sharedDue.Store(true)
	}
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	synced := node.Synced()
	now := time.Now()
	if !s.sharedDue.Swap(false) && len(s.sharedPending) == 0 && s.sharedRepair == nil && synced == s.sharedWasSynced && now.Sub(s.sharedRan) < sharedSafety {
		return
	}
	s.sharedRan, s.sharedWasSynced = now, synced
	s.sharedRounds.Add(1)
	repair := s.sharedRepair
	s.sharedRepair = nil
	for _, t := range s.shared {
		if s.returns(ctx, t, synced) {
			continue
		}
		if repair[t.class] {
			s.repairThing(ctx, t)
		}
		s.syncThing(ctx, t, synced)
	}
	// Every other key of the store, shared without registration.
	for _, t := range s.genericThings(ctx, synced) {
		if repair[t.class] {
			s.repairThing(ctx, t)
		}
		s.syncThing(ctx, t, synced)
	}
	if synced {
		// Noted in the node's store, not only in memory: after a restart
		// that finds no member it decides whether the node may serve alone.
		if !s.inStepNoted.Swap(true) && node.Mark(markInStep) == "" {
			_ = node.SetMark(markInStep, "1")
		}
		s.sharedApplied.Store(true)
		if !s.sharedNotesDone {
			s.sharedNotesDone = true
			s.saveSharedNotes()
		}
	}
}

// syncThing is syncShared for one thing. Called with sharedMu held.
func (s *ClusterState) syncThing(ctx context.Context, t sharedThing, synced bool) {
	readAt := time.Now()
	blob, err := t.read(ctx)
	if err != nil {
		s.sharedDue.Store(true) // read again with the next look
		return
	}
	local, err := t.codec.split(blob)
	if err != nil {
		ratelog.Warn(s.core.Log, "cluster: a value of this node is not read as entries, it is not shared", "thing", t.key(), "err", err)
		return
	}
	marks := s.marksOf(t)
	base := s.sharedBase[t.key()]
	s.migrateMarks(t, marks, local)
	// changed: the state of this node changed. savedBase: only a mark for
	// 0.1.0-alpha.15 did, which is stored and nothing more.
	changed, savedBase := false, false

	// What other nodes changed since the last round.
	pending := s.sharedPending[t.key()]
	pending, stop := s.catchUpThing(ctx, t, blob, local, marks, pending, synced)
	if stop {
		return
	}
	delete(s.sharedPending, t.key())

	deferred := map[string]bool{} // entries that wait for the next round
	s.reconcilePending(t, local, marks, pending, deferred)
	t.dropPendingAlreadyMarked(marks, pending)
	if blob, local, pending, stop = s.settleLives(ctx, t, blob, local, marks, pending, deferred); stop {
		return
	}
	if len(pending) > 0 {
		s.addRemovalParents(t, local, pending)
	}
	if len(pending) > 0 {
		var applied bool
		blob, local, applied, stop = s.applyPendingEntries(ctx, t, blob, local, marks, pending)
		if stop {
			return
		}
		changed = changed || applied
	}

	// What changed on this node. Before its first sync a node publishes
	// nothing: it does not know yet what the group holds.
	synced = s.holdOwnFirstKeys(t, local, marks, synced)
	if synced {
		name := s.node.Name()
		sent, published, baseSaved := s.publishLocalSets(t, name, local, marks, base, deferred)
		changed = changed || published
		savedBase = savedBase || baseSaved
		if s.publishLocalRemovals(t, name, local, marks, deferred, sent, readAt) {
			changed = true
		}
	}
	if savedBase && !changed {
		s.saveMarks(t)
	}
	if changed {
		s.saveMarks(t)
		// What this round wrote is looked at once more: the value it stored
		// may differ from what it was handed (a node validates and may keep
		// its own), and the state of the node changed for the fingerprint.
		s.sharedDue.Store(true)
		s.stateGen.Add(1)
	}
}

// catchUpThing handles the first round in which this node is in step with the
// group: take the entries the group holds and this node never saw. An entry
// both hold is the group's; what this node held of it is kept. stop is true
// when the round ends here (the node takes the group's state as a whole, or
// the records of the group were not read).
func (s *ClusterState) catchUpThing(ctx context.Context, t sharedThing, blob []byte, local map[string][]byte, marks map[string]string, pending map[string]pendingEntry, synced bool) (map[string]pendingEntry, bool) {
	if !synced || s.sharedCaught[t.key()] {
		return pending, false
	}
	if s.sharedCaught == nil {
		s.sharedCaught = map[string]bool{}
	}
	node := s.node
	if node.TakesGroupState() {
		s.sharedCaught[t.key()] = true
		delete(s.sharedPending, t.key())
		s.takeGroupThing(ctx, t, blob, local)
		return pending, true
	}
	recs, err := s.classState(t)
	if err != nil {
		// Not read. The thing counts as taken only once the records
		// were read: marked as taken here, a record this node received
		// before it stopped and never applied waited for the repair,
		// and the round went on to publish what this node holds over
		// records it had not looked at. Nothing of this round is applied
		// or published, and what was noted stays noted.
		s.sharedDue.Store(true)
		ratelog.Warn(s.core.Log, "cluster: the records of the group were not read at the first round in step, the thing waits", "thing", t.key(), "err", err)
		return pending, true
	}
	s.sharedCaught[t.key()] = true
	return s.initialGroupEntries(t, pending, recs, local, marks), false
}

// initialGroupEntries adds the entries the group holds and this node never
// saw to pending.
func (s *ClusterState) initialGroupEntries(t sharedThing, pending map[string]pendingEntry, recs []*contract.Record, local map[string][]byte, marks map[string]string) map[string]pendingEntry {
	nodeID := s.node.ID()
	for _, rec := range recs {
		if thing, ok := contract.ThingOf(rec.Class, rec.ID); !ok || thing != t.id {
			continue
		}
		v, err := contract.DecodeValue(rec)
		if err != nil {
			continue
		}
		p, ok := entryValue(rec)
		if !ok {
			continue
		}
		if _, queued := pending[v.K]; queued {
			continue
		}
		if !t.recordIsNews(rec, nodeID, v.K, p, local, marks) {
			continue
		}
		if pending == nil {
			pending = map[string]pendingEntry{}
		}
		pending[v.K] = p
	}
	return pending
}

// recordIsNews reports whether a record of the group says something this node
// has not brought in step yet.
func (t sharedThing) recordIsNews(rec *contract.Record, nodeID, k string, p pendingEntry, local map[string][]byte, marks map[string]string) bool {
	m, seen := marks[k]
	if !seen {
		return !rec.Deleted
	}
	// An entry this node brought in step before. Its record may have changed
	// without a note: the node took the record into cluster.db and stopped
	// before this loop put it into the value, and the note went with the
	// process. When nothing changed here since, the record is taken now. It
	// used to wait for the repair, and after an upgrade from marks of bytes
	// the node published its old value over it, with a new clock. A legacy
	// mark that fits neither side (migrateMarks) is taken as well: nothing
	// says which change is later, the group's stands on every node already,
	// and what this node held is kept.
	cur, here := local[k]
	unchanged := here && t.marked(k, m, cur)
	news := p.v == nil || !t.marked(k, m, p.v)
	if !news || !(unchanged || (legacyMark(m) && rec.Origin != nodeID)) {
		return false
	}
	if here && p.v != nil && t.same(k, cur, p.v) {
		return false
	}
	return true
}

// reconcilePending checks every noted entry against the record that is its
// state now. A record that says what this node already brought in step is no
// news: the same entry carried into a new group by two nodes, or a value set
// back to what it was. It must not take back a change made on this node that
// has not left yet (a node publishes only once it is in step).
//
// And what was noted is not taken on trust: between the note and this round
// the record of the entry may have lost. The handler notes a record when it
// arrives; a record this node publishes a moment later, or one of a third
// node, may beat it, and then the note names a value that is not the group's
// any more. Applied all the same, it left this node with a value no record
// holds while its marks said "in step" (third lab measurement, S2: two nodes
// wrote the first keys of the browser check in the same second, and one ran
// with the loser for half a minute, until the repair). So every noted entry
// is looked up: the record that is the state of the entry now decides, by
// the clocks, not by which note came first.
func (s *ClusterState) reconcilePending(t sharedThing, local map[string][]byte, marks map[string]string, pending map[string]pendingEntry, deferred map[string]bool) {
	self := s.node.ID()
	for k, p := range pending {
		rec, err := s.entryRecord(t, k)
		if err != nil {
			// Not read, so nothing says whether the note still names the
			// state of the entry. Applied on trust, a note of a record that
			// lost meanwhile put an old value over the one the group holds.
			// The entry waits for the next round and its lookup, and nothing
			// of it is published in this one.
			s.deferEntry(t, k, p)
			delete(pending, k)
			deferred[k] = true
			ratelog.Warn(s.core.Log, "cluster: the record of an entry was not read, the entry waits", "thing", t.key(), "err", err)
			continue
		}
		if rec == nil {
			delete(pending, k) // no record holds the entry any more
			continue
		}
		if t.ownRecordChangedHere(self, rec, local, marks, k) {
			// This node's own record is the state, and the entry changed
			// here since: that change leaves with this round.
			delete(pending, k)
			continue
		}
		p, ok := entryValue(rec)
		if !ok {
			continue
		}
		if t.holdsPendingState(p, local, marks, k) {
			delete(pending, k) // this node holds the state of the entry already
			continue
		}
		pending[k] = p
	}
}

// ownRecordChangedHere reports whether rec is this node's own record and the
// entry changed on this node since.
func (t sharedThing) ownRecordChangedHere(self string, rec *contract.Record, local map[string][]byte, marks map[string]string, k string) bool {
	if rec.Origin != self {
		return false
	}
	cur, here := local[k]
	mark, marked := marks[k]
	return (here && (!marked || !t.marked(k, mark, cur))) || (!here && marked)
}

// holdsPendingState reports whether this node holds the state of an entry
// already: p is the state the record holds.
func (t sharedThing) holdsPendingState(p pendingEntry, local map[string][]byte, marks map[string]string, k string) bool {
	cur, here := local[k]
	mark, marked := marks[k]
	if p.v == nil {
		return !here && !marked
	}
	return here && t.same(k, cur, p.v) && marked && t.marked(k, mark, cur)
}

// dropPendingAlreadyMarked removes from pending the entries this node holds
// as the group's state already. A removal is always taken: an entry the group
// removed never comes back through a node that still holds it.
func (t sharedThing) dropPendingAlreadyMarked(marks map[string]string, pending map[string]pendingEntry) {
	for k, p := range pending {
		if m, seen := marks[k]; p.v != nil && seen && t.marked(k, m, p.v) {
			delete(pending, k)
		}
	}
}

// addRemovalParents adds the record of an object whose last entry was removed.
// The removal of the last entry of an object leaves the object empty, and the
// node that removed it may hold the empty object as an entry of its own (the
// map of the website policies: `["entries"]` with the value {}). That entry
// said nothing while this node held entries in the object, so it was not put
// in when it came. Now it says what the object is: the record that is its
// state is put in with the removal. Without it this node held no object where
// the group holds an empty one, the two named a difference of their states,
// and only the repair ended it.
//
// The record is put in whatever it says. The codec decides whether it takes
// effect: an object that still holds entries on this node keeps them, against
// an empty object and against any other value (objectCodec.join), so the
// removal of one entry never installs a value over the entries next to it.
func (s *ClusterState) addRemovalParents(t sharedThing, local map[string][]byte, pending map[string]pendingEntry) {
	pc, ok := t.codec.(interface{ parents(key string) []string })
	if !ok {
		return
	}
	for k, p := range pending {
		if p.v != nil {
			continue
		}
		for _, pk := range pc.parents(k) {
			if _, queued := pending[pk]; queued {
				continue
			}
			if _, here := local[pk]; here {
				continue
			}
			rec, err := s.entryRecord(t, pk)
			if err != nil {
				// Not read. Applied now, the removal left this node without
				// the object the group holds, until the repair. It waits for
				// the next round and its lookup.
				s.deferEntry(t, k, p)
				delete(pending, k)
				ratelog.Warn(s.core.Log, "cluster: the record of an object was not read, the removal of its entry waits", "thing", t.key(), "err", err)
				break
			}
			if rec == nil || rec.Deleted {
				continue
			}
			if pe, ok := entryValue(rec); ok {
				pending[pk] = pe
			}
		}
	}
}

// applyPendingEntries joins the entries of the group into the value of this
// node and writes it. It returns the value and entries read back after the
// write. stop is true when the round ends here: the value changed on this node
// meanwhile, or it was not read back.
func (s *ClusterState) applyPendingEntries(ctx context.Context, t sharedThing, blob []byte, local map[string][]byte, marks map[string]string, pending map[string]pendingEntry) ([]byte, map[string][]byte, bool, bool) {
	set, del := map[string][]byte{}, []string{}
	from := ""
	for k, p := range pending {
		from = p.node
		if p.v == nil {
			del = append(del, k)
		} else {
			set[k] = p.v
		}
	}
	// What the marks say is what this round stored, not what it reads back:
	// a change made on this node between the two is a change of its own and
	// leaves with this round. Marked as in step, it stayed on this node, a
	// value no record holds, until the repair put the value of the group
	// back over it.
	stored, err := s.writeJoined(ctx, t, blob, set, del)
	if errors.Is(err, store.ErrChanged) {
		// The value changed on this node while this round put it together.
		// Nothing is written and nothing is noted: the entries wait, and the
		// next round reads the value anew.
		s.requeuePending(t, pending)
		s.sharedDue.Store(true)
		return blob, local, false, true
	}
	if err != nil {
		// The node keeps its own. It notes the entries as in step all the
		// same: its own value of them must not go to the group as if it were
		// a new change.
		stored = local
		ratelog.Error(s.core.Log, "cluster: a change of another node was not applied, this node keeps its own", "thing", t.key(), "from", from, "err", err)
	} else {
		// Any local entry never brought in step yet that is replaced by the
		// group's value is kept in cluster.db (table replaced). So is an entry
		// under a legacy mark that fits neither side (migrateMarks): it changed
		// here, and nothing says whether the group's value is later.
		s.keepReplacedEntries(t, local, marks, pending)
		s.core.Log.Info("cluster: took a change of another node", "thing", t.key(), "from", from, "entries", len(pending))
	}
	blob, local, err = s.rereadThing(ctx, t)
	if err != nil {
		s.sharedDue.Store(true)
		return blob, local, false, true
	}
	for k := range pending {
		if v, ok := stored[k]; ok {
			s.setMark(t, k, v)
		} else {
			s.dropMark(t, k)
		}
	}
	return blob, local, true, false
}

// writeJoined joins set and del into the value, splits the result for the
// marks, and writes the value.
func (s *ClusterState) writeJoined(ctx context.Context, t sharedThing, blob []byte, set map[string][]byte, del []string) (map[string][]byte, error) {
	next, err := t.codec.join(blob, set, del)
	var stored map[string][]byte
	if err == nil {
		stored, err = t.codec.split(next)
	}
	if err == nil {
		if s.sharedBeforeWrite != nil {
			s.sharedBeforeWrite(t.key())
		}
		err = t.write(ctx, blob, next)
	}
	return stored, err
}

// rereadThing reads back the value of a thing after a write.
func (s *ClusterState) rereadThing(ctx context.Context, t sharedThing) ([]byte, map[string][]byte, error) {
	blob, err := t.read(ctx)
	if err != nil {
		return blob, nil, err
	}
	local, err := t.codec.split(blob)
	return blob, local, err
}

// keepReplacedEntries keeps in cluster.db (table replaced) any local entry
// never brought in step yet that is replaced by the group's value, and a
// removal under a legacy mark that fits neither side.
func (s *ClusterState) keepReplacedEntries(t sharedThing, local map[string][]byte, marks map[string]string, pending map[string]pendingEntry) {
	node := s.node
	for k, p := range pending {
		cur, here := local[k]
		if m, seen := marks[k]; seen && legacyMark(m) && !here && p.v != nil {
			// Removed on this node under a legacy mark that does not fit the
			// group's value: the group changed the entry too, and nothing says
			// which is later. The group's value stands, so the entry is back
			// here. There is no value to keep, so the removal itself is kept:
			// a row without a value, under the name of the entry and
			// removedSuffix.
			if kerr := node.Keep(t.key()+" "+k+removedSuffix, []byte{}); kerr == nil {
				s.core.Log.Warn("cluster: this node had removed an entry and takes the group's value of it; the removal is noted in cluster.db (table replaced), remove the entry again if it is to go", "thing", t.key(), "entry", k)
			} else {
				s.core.Log.Error("cluster: this node had removed an entry and took the group's value of it, and the removal could not be noted in cluster.db (table replaced); remove the entry again if it is to go", "thing", t.key(), "entry", k, "err", kerr)
			}
			continue
		}
		if m, seen := marks[k]; seen && !(legacyMark(m) && here && !t.marked(k, m, cur)) {
			continue
		}
		if here && (p.v == nil || !t.same(k, cur, p.v)) {
			if kerr := node.Keep(t.key()+" "+k, cur); kerr == nil {
				s.core.Log.Warn("cluster: this node takes the group's value of an entry both held; its own is kept in cluster.db (table replaced)", "thing", t.key(), "entry", k)
			} else {
				s.core.Log.Error("cluster: this node took the group's value of an entry both held, and its own could not be kept in cluster.db (table replaced)", "thing", t.key(), "entry", k, "err", kerr)
			}
		}
	}
}

// requeuePending puts the entries of a round back among the notes, for the
// next round. A note that arrived meanwhile stands.
func (s *ClusterState) requeuePending(t sharedThing, pending map[string]pendingEntry) {
	if s.sharedPending[t.key()] == nil {
		s.sharedPending[t.key()] = map[string]pendingEntry{}
	}
	for k, p := range pending {
		if _, newer := s.sharedPending[t.key()][k]; !newer {
			s.sharedPending[t.key()][k] = p
		}
	}
}

// holdOwnFirstKeys handles the things every node makes at its first start
// (firstOnce). Before its first sync a node publishes nothing: it does not
// know yet what the group holds. Made on every node at its first start and
// meant to be one for the group: the node that keeps the group's tasks hands
// its own over, the others wait for it. Once each of these entries was in
// step, or the wait is over, the thing is handed over like any other: what
// changes later (the rotation of the keys, run once for the group) leaves at
// once. Each of them, not one: they arrive one by one, and a node that took
// the first and then handed over the rest of its own mixed two sets of keys.
func (s *ClusterState) holdOwnFirstKeys(t sharedThing, local map[string][]byte, marks map[string]string, synced bool) bool {
	if !synced || t.hold == nil || s.firstKeysDone || len(local) == 0 {
		return synced
	}
	own := false
	for k := range local {
		if _, seen := marks[k]; !seen && t.first(k) {
			own = true
			break
		}
	}
	if own && t.hold() {
		s.sharedDue.Store(true)
		return false
	}
	s.firstKeysDone = true
	return synced
}

// publishLocalSets hands over the entries of this node that changed since the
// last round. It returns how many entries were published and whether the marks
// changed or only the base of a 0.1.0-alpha.15 mark did.
func (s *ClusterState) publishLocalSets(t sharedThing, name string, local map[string][]byte, marks map[string]string, base map[string]string, deferred map[string]bool) (sent int, changed, savedBase bool) {
	for k, v := range local {
		if deferred[k] {
			continue
		}
		h := t.mark(k, v)
		if marks[k] == h {
			// In step. The bytes may have changed all the same (the same value
			// in another order of fields): the mark for 0.1.0-alpha.15 follows
			// them, or that version would publish the entry as changed after a
			// rollback.
			if b := sum(v); base[k] != b {
				base[k] = b
				savedBase = true
			}
			continue
		}
		// The record that is the state of the entry says the same already:
		// nothing changed here.
		if s.localMatchesRecord(t, k, v) {
			s.setMark(t, k, v)
			changed = true
			continue
		}
		if sent >= maxEntryPublishes {
			s.sharedDue.Store(true) // the rest with the next look
			break
		}
		if tooLarge(k, v) {
			ratelog.Warn(s.core.Log, "cluster: an entry is too large to share, it holds on this node only", "thing", t.key(), "bytes", len(v))
			s.setMark(t, k, v)
			changed = true
			continue
		}
		if _, err := s.node.Publish(t.class, contract.EntryID(t.id, k), contract.NewValue(k, v, name), false, time.Time{}); errors.Is(err, mesh.ErrOutlived) {
			s.sharedDue.Store(true) // the record came since: the next round takes it (settleLives)
			continue
		} else if err != nil {
			ratelog.Warn(s.core.Log, "cluster: change not handed to the group (it holds on this node)", "thing", t.key(), "err", err)
			s.sharedDue.Store(true)
			break
		}
		s.noteValueInCluster(t.class, contract.EntryID(t.id, k))
		s.setMark(t, k, v)
		changed = true
		sent++
	}
	return sent, changed, savedBase
}

// localMatchesRecord reports whether the record that is the state of entry k
// already says v.
func (s *ClusterState) localMatchesRecord(t sharedThing, k string, v []byte) bool {
	rec, err := s.entryRecord(t, k)
	if err != nil || rec == nil || rec.Deleted {
		return false
	}
	p, ok := entryValue(rec)
	return ok && t.same(k, p.v, v)
}

// publishLocalRemovals hands tombstones for entries that are gone on this node
// to the group.
func (s *ClusterState) publishLocalRemovals(t sharedThing, name string, local map[string][]byte, marks map[string]string, deferred map[string]bool, sent int, readAt time.Time) bool {
	changed := false
	for k := range marks {
		if _, ok := local[k]; ok || deferred[k] {
			continue
		}
		if sent >= maxEntryPublishes {
			s.sharedDue.Store(true)
			break
		}
		// Gone on this node: a tombstone, so it is gone on every node.
		_, err := s.node.Publish(t.class, contract.EntryID(t.id, k), &contract.Value{K: k, Node: name}, true, s.removalExpires(t, k, readAt))
		if err != nil && !errors.Is(err, mesh.ErrOutlived) { // or the group removed it later
			ratelog.Warn(s.core.Log, "cluster: removal not handed to the group (it holds on this node)", "thing", t.key(), "err", err)
			s.sharedDue.Store(true)
			break
		}
		s.noteValueInCluster(t.class, contract.EntryID(t.id, k))
		s.dropMark(t, k)
		changed = true
		sent++
	}
	return changed
}

// classState returns the records of the class of a thing as this node
// holds them.
func (s *ClusterState) classState(t sharedThing) ([]*contract.Record, error) {
	if s.sharedState != nil {
		return s.sharedState(t.key())
	}
	return s.node.State(t.class)
}

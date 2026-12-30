package internal

import (
	"context"
	"errors"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// An account and a token of an agent stay deleted, whatever another node changed of them later
// (contracts/cluster.md section 3). The mesh holds that among the records (mesh/write_again.go).
// Here it holds for the rows of this node that are no record yet: a row that was changed or
// created here and has not left.

// lifeOfRow says how a row of this node stands to the record of it.
type lifeOfRow int

const (
	sameLife  lifeOfRow = iota // the clock decides, as for every other thing
	endedLife                  // the record is of the removal, or of a later life
	laterLife                  // the row was created after what the record says
)

// rowSeen is what the last look saw of a row: when it was created, and whether it was removed
// here, with a removal that has not left yet.
type rowSeen struct {
	created int64
	removed bool
}

func lifeAgainst(rec *contract.Record, thing string, row []byte) lifeOfRow {
	created, ok := contract.CreatedOfRow(thing, row)
	recorded, known := contract.Generation(rec)
	switch {
	case !ok || !known:
		return sameLife
	case recorded > created || recorded == created && rec.Deleted:
		return endedLife
	case recorded < created:
		return laterLife
	}
	return sameLife
}

// settleLives goes through the rows that changed here. One whose life has ended is noted in
// pending, so that this round takes what the group holds. One of a later life than the record is
// taken out of pending and leaves with this round. Called with sharedMu held.
func (s *ClusterState) settleLives(ctx context.Context, t sharedThing, blob []byte, local map[string][]byte, marks map[string]string, pending map[string]pendingEntry, deferred map[string]bool) (_ []byte, _ map[string][]byte, _ map[string]pendingEntry, stop bool) {
	if !contract.CreatedOnce(t.class, t.id) {
		return blob, local, pending, false
	}
	if pending == nil {
		pending = map[string]pendingEntry{}
	}
	again := map[string][]byte{}
	for k, row := range local {
		mark, marked := marks[k]
		if marked && t.marked(k, mark, row) {
			continue
		}
		rec, err := s.entryRecord(t, k)
		if err != nil {
			s.sharedDue.Store(true)
			if p, noted := pending[k]; noted {
				s.deferEntry(t, k, p)
				delete(pending, k)
			}
			deferred[k] = true
			continue
		}
		if rec != nil {
			s.settleRow(t, k, row, rec, marked, pending, again)
		}
	}
	if len(again) > 0 {
		if blob, local, stop = s.writeCreatedAgain(ctx, t, blob, local, again); stop {
			s.requeuePending(t, pending)
			return blob, local, pending, true
		}
	}
	seen := s.sharedRows[t.key()]
	rows := map[string]rowSeen{}
	for k, row := range local {
		if p, noted := pending[k]; !noted || p.v != nil {
			created, _ := contract.CreatedOfRow(t.id, row)
			rows[k] = rowSeen{created: created}
		}
	}
	s.settleRemovals(t, local, marks, pending, deferred, seen, rows)
	if s.sharedRows == nil {
		s.sharedRows = map[string]map[string]rowSeen{}
	}
	s.sharedRows[t.key()] = rows
	return blob, local, pending, false
}

// settleRow settles one row that changed here against its record. A row that a person created
// again on a clock that is behind goes into again, with the time it gets.
func (s *ClusterState) settleRow(t sharedThing, k string, row []byte, rec *contract.Record, marked bool, pending map[string]pendingEntry, again map[string][]byte) {
	switch lifeAgainst(rec, t.id, row) {
	case endedLife:
		if _, noted := pending[k]; rec.Deleted && !marked && !noted && s.appeared(t, k) {
			// This node knew of the removal, so the row was created anew. The clock of the
			// node that removed it is ahead.
			removed, _ := contract.Generation(rec)
			if lifted, err := contract.WithCreated(t.id, row, removed+1); err == nil {
				again[k] = lifted
				return
			}
		}
		if p, ok := entryValue(rec); ok {
			s.giveUpRow(t, k, row)
			pending[k] = p
		}
	case laterLife:
		if marked || rec.Deleted { // a node that enters a group takes the group's account
			delete(pending, k)
		}
	}
}

// appeared reports whether a row that is here now was not at the last look of this process.
func (s *ClusterState) appeared(t sharedThing, k string) bool {
	seen, looked := s.sharedRows[t.key()]
	before, was := seen[k]
	return looked && (!was || before.removed)
}

// writeCreatedAgain writes the rows of settleRow into the table. stop: it did not, and the round
// ends.
func (s *ClusterState) writeCreatedAgain(ctx context.Context, t sharedThing, blob []byte, local, again map[string][]byte) (_ []byte, _ map[string][]byte, stop bool) {
	_, err := s.writeJoined(ctx, t, blob, again, nil)
	if err == nil {
		s.core.Log.Info("cluster: something deleted was created again while the clocks of two gateways differ; its creation counts as right after the deletion", "thing", t.key(), "entries", len(again))
		blob, local, err = s.rereadThing(ctx, t)
	}
	if err == nil {
		return blob, local, false
	}
	s.sharedDue.Store(true)
	if !errors.Is(err, store.ErrChanged) {
		ratelog.Error(s.core.Log, "cluster: what was created again is not handed to the group yet", "thing", t.key(), "err", err)
	}
	return blob, local, true
}

// settleRemovals goes through the rows that were removed here, by a removal that has not left.
// It stands against a change another node made of the same row meanwhile, and not against a row
// that was created there since. What was removed is noted in rows.
func (s *ClusterState) settleRemovals(t sharedThing, local map[string][]byte, marks map[string]string, pending map[string]pendingEntry, deferred map[string]bool, seen, rows map[string]rowSeen) {
	for k := range marks {
		if _, here := local[k]; here || deferred[k] {
			continue
		}
		rec, err := s.entryRecord(t, k)
		if err != nil || rec == nil || rec.Deleted {
			continue
		}
		recorded, known := contract.Generation(rec)
		if !known {
			continue
		}
		// Not seen since the start: what the record says now is what was removed.
		removed := recorded
		if before, was := seen[k]; was {
			removed = before.created
		}
		rows[k] = rowSeen{created: removed, removed: true}
		p, noted := pending[k]
		switch {
		case recorded > removed && !noted:
			if p, ok := entryValue(rec); ok {
				pending[k] = p
			}
		case recorded <= removed && noted:
			s.giveUpRow(t, k, p.v)
			delete(pending, k)
		}
	}
}

// giveUpRow keeps a row that was changed, here or on another node, after its life ended.
func (s *ClusterState) giveUpRow(t sharedThing, k string, row []byte) {
	if err := s.node.Keep(t.key()+" "+k, row); err != nil {
		s.core.Log.Error("cluster: a change is of something that was deleted; it is given up and could not be kept in cluster.db (table replaced)", "thing", t.key(), "entry", k, "err", err)
		return
	}
	s.core.Log.Warn("cluster: a change is of something that was deleted, or created again since; it is given up and kept in cluster.db (table replaced)", "thing", t.key(), "entry", k)
}

// removalExpires is until when the group remembers that an entry is gone. seen is when this node
// read that it is. The clock of the node that created the row may have been ahead, and the row is
// gone all the same.
func (s *ClusterState) removalExpires(t sharedThing, k string, seen time.Time) time.Time {
	if !contract.CreatedOnce(t.class, t.id) {
		return time.Now().Add(entryTombstoneKeep)
	}
	return contract.RemovalExpires(time.UnixMilli(max(seen.UnixMilli(), s.sharedRows[t.key()][k].created)))
}

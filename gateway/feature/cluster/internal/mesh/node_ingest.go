package mesh

import (
	"encoding/json"
	"errors"
	"sort"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// wireItem is one record of a mesh answer as it came, with its decoded form.
type wireItem struct {
	rec contract.Record
	raw []byte
}

// unreadKey names a record kept unread by its origin and sequence number.
type unreadKey struct {
	origin string
	seq    uint64
}

// heldSet is, per origin, the first sequence number this node has to ask
// for again: a record that may pass later (the clock, an origin not known
// yet) holds its origin's vector back.
type heldSet map[string]uint64

func (h heldSet) hold(r *contract.Record) {
	if cur, ok := h[r.Origin]; !ok || r.Seq < cur {
		h[r.Origin] = r.Seq
	}
}

// take is takeRecords for the answer of a member.
func (n *Node) take(raws []json.RawMessage, covered map[string]uint64) (applied int, err error) {
	applied, _, err = n.takeRecords(raws, covered, true)
	return applied, err
}

// takeRecords checks and applies records a peer sent, and then moves the
// vector to what the answer covered. A record that may pass later (the
// clock, an origin not known yet) holds the vector of its origin back, so it
// is asked for again, and held says so; a record that can never pass is
// counted and skipped. member: the records come from a member's answer;
// otherwise (a hello and its answer, whose sender may be no member) a record
// of a version this node cannot read is not kept, so a stranger stores
// nothing it cannot check.
func (n *Node) takeRecords(raws []json.RawMessage, covered map[string]uint64, member bool) (applied int, held bool, err error) {
	// One take at a time, to its end: a node calls several members at once
	// and each brings the same records. Without this the second call finds
	// nothing new and reports the node in step while the first still
	// applies what it took (an erasure takes a moment).
	n.takeMu.Lock()
	defer n.takeMu.Unlock()
	// Counted until the handlers below have run (deferred later, so they
	// run before this).
	n.taking.Add(1)
	defer n.taking.Add(-1)

	items := n.parseAnswer(raws)
	have, err := n.vectorNow()
	if err != nil {
		return 0, false, err
	}
	again := n.retake.Load() > 0
	// An answer that brings nothing and covers nothing new, which is what
	// a member in step answers every few seconds, needs no look at the
	// roster and no write.
	if len(items) == 0 && !again && !coversNews(covered, have) {
		return 0, false, nil
	}
	if err := n.reload(); err != nil {
		return 0, false, err
	}
	// The handlers run after the write lock is given back: a handler may
	// hold a lock of its own that a Publish of the same owner waits with.
	var won []*contract.Record
	refused := n.refusedHandlers()
	defer func() { n.afterTake(won, applied) }()
	n.wmu.Lock()
	defer n.wmu.Unlock()
	applied, heldFrom, err := n.applyItems(items, have, again, member, refused, &won)
	if err != nil {
		return applied, false, err
	}
	// Records put off (a clock ahead, an origin not known yet) are asked for
	// again: until they are taken this node is not in step with the member.
	return applied, len(heldFrom) > 0, n.raiseCovered(covered, heldFrom, have)
}

// parseAnswer decodes the records of an answer that may have passed the
// store: a record over the wire bound, or one without origin or sequence
// number, is counted and dropped. The survivors come out members first (a
// record may be signed by a member this answer brings), by clock.
func (n *Node) parseAnswer(raws []json.RawMessage) []*wireItem {
	items := make([]*wireItem, 0, len(raws))
	for _, raw := range raws {
		rec := contract.Record{}
		if len(raw) > contract.MaxRecord || json.Unmarshal(raw, &rec) != nil || rec.Origin == "" || rec.Seq == 0 {
			n.Rejected.Add(1)
			continue
		}
		items = append(items, &wireItem{rec: rec, raw: raw})
	}
	// Members first: a record may be signed by a member this answer brings.
	sort.SliceStable(items, func(i, j int) bool {
		mi, mj := items[i].rec.Class == contract.ClassMembers, items[j].rec.Class == contract.ClassMembers
		if mi != mj {
			return mi
		}
		return items[i].rec.HLC < items[j].rec.HLC
	})
	return items
}

// coversNews reports whether the vector the answer covers is ahead of this
// node's in anything.
func coversNews(covered, have map[string]uint64) bool {
	for origin, seq := range covered {
		if seq > have[origin] {
			return true
		}
	}
	return false
}

func (n *Node) refusedHandlers() map[string]func(*contract.Record) bool {
	n.hmu.Lock()
	defer n.hmu.Unlock()
	return n.refused
}

// afterTake runs the handlers of the records that became the state here,
// and wakes the sync calls that wait when this take applied anything: the
// peers of this node may lack what it just took.
func (n *Node) afterTake(won []*contract.Record, applied int) {
	n.hmu.Lock()
	hs := n.handlers
	n.hmu.Unlock()
	for _, rec := range won {
		for _, f := range hs[rec.Class] {
			f(rec)
		}
	}
	if applied > 0 {
		n.wake()
	}
}

// raiseCovered moves the vector to what the answer covered, held back per
// origin to the sequence number before the first record this node has to
// ask for again.
func (n *Node) raiseCovered(covered map[string]uint64, heldFrom heldSet, have map[string]uint64) error {
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	for origin, seq := range covered {
		if first, ok := heldFrom[origin]; ok && first <= seq {
			seq = first - 1
		}
		if seq > have[origin] {
			if err := raiseVector(tx, origin, seq); err != nil {
				tx.Rollback()
				return err
			}
		}
	}
	return tx.Commit()
}

// applyItems checks and stores the records of an answer, one at a time,
// and reports how many became the state here, together with the origins
// whose records are put off. The records that became the state here and
// were written by another node are appended to won.
func (n *Node) applyItems(items []*wireItem, have map[string]uint64, again, member bool,
	refused map[string]func(*contract.Record) bool, won *[]*contract.Record) (int, heldSet, error) {
	heldFrom := heldSet{}
	applied := 0
	now := n.now()
	for _, it := range items {
		rec, raw := &it.rec, it.raw
		// Resync looks at records the vector says this node has: the store
		// then decides, and leaves alone what it holds already.
		if rec.Seq <= have[rec.Origin] && !again {
			continue
		}
		cerr := n.checkRecord(rec, now)
		if cerr == nil {
			if n.refusedRecord(refused, rec) {
				continue
			}
			ok, again, err := n.storeTook(rec, raw)
			if err != nil {
				return applied, heldFrom, err
			}
			if again != nil {
				applied++
				n.Applied.Add(1)
				*won = append(*won, again)
				n.log.Warn("cluster: another gateway changed something that was deleted before, or created again since; the deletion stands", "thing", again.ID, "deleted", again.Deleted)
				continue
			}
			if !ok {
				continue
			}
			applied++
			n.noteTook(rec, won)
			continue
		}
		unread, err := n.handleRefusal(rec, raw, cerr, now, member)
		if err != nil {
			return applied, heldFrom, err
		}
		if !unread {
			heldFrom.hold(rec)
		}
	}
	return applied, heldFrom, nil
}

// checkRecord checks one record against the roster with the clock now
// given. nil: it may pass (or lose against the one held); otherwise the
// reason.
func (n *Node) checkRecord(rec *contract.Record, now time.Time) error {
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	return n.roster.Check(rec, now)
}

// refusedRecord reports whether a Refuse handler of the class does not let
// a record that passed every check into the store.
func (n *Node) refusedRecord(refused map[string]func(*contract.Record) bool, rec *contract.Record) bool {
	f := refused[rec.Class]
	return f != nil && f(rec)
}

// storeTook writes a record that passed every check and reports whether it
// became the state of its (class, id) here. The clock of this node is
// moved past the record's clock. again is the record this node wrote after
// it, because what lost has to stand (writeAgain).
func (n *Node) storeTook(rec *contract.Record, raw []byte) (ok bool, again *contract.Record, err error) {
	tx, err := n.db.Begin()
	if err != nil {
		return false, nil, err
	}
	defer tx.Rollback()
	held, err := heldRow(tx, rec)
	if err != nil {
		return false, nil, err
	}
	if ok, err = put(tx, rec, raw); err != nil {
		return false, nil, err
	}
	switch {
	case held == nil:
	case ok:
		again, err = n.writeAgain(tx, rec, held)
	default:
		again, err = n.writeAgain(tx, held, rec)
	}
	if err != nil {
		return false, nil, err
	}
	if err := tx.Commit(); err != nil {
		return false, nil, err
	}
	n.clock.Observe(rec.HLC)
	return ok, again, nil
}

// noteTook counts a record that became the state here, puts it into the
// roster when it is a member record, and hands it to the handlers of this
// node unless it is this node's own.
func (n *Node) noteTook(rec *contract.Record, won *[]*contract.Record) {
	n.Applied.Add(1)
	if rec.Class == contract.ClassMembers {
		n.rmu.Lock()
		n.roster.Set(rec)
		n.rosterMark = ""
		n.rmu.Unlock()
	}
	if rec.Origin != n.id {
		*won = append(*won, rec)
	}
}

// handleRefusal takes a record that did not pass its check. A version or a
// class of a later build is kept unread (not stored as the state) and
// reports true when it is the group's and a member's; a clock or origin
// that may pass later is counted and logged as a warning and left to the
// caller to hold back; everything else is counted and dropped.
func (n *Node) handleRefusal(rec *contract.Record, raw []byte, cerr error, now time.Time, member bool) (bool, error) {
	switch {
	case errors.Is(cerr, contract.ErrVersion), errors.Is(cerr, contract.ErrClass):
		// A version or a class of a later build: kept as it came and
		// handed on, read when this node runs that build (readUnread).
		if rec.Group == n.group && member {
			if err := n.keepUnread(rec, raw); err != nil {
				return false, err
			}
			n.Unread.Add(1)
		}
		return true, nil
	case errors.Is(cerr, contract.ErrClock), errors.Is(cerr, contract.ErrOrigin):
		n.noteHeld(rec, cerr, now)
		return false, nil
	default:
		n.Rejected.Add(1)
		n.log.Warn("cluster: record refused", "origin", rec.Origin, "seq", rec.Seq, "class", rec.Class, "reason", cerr)
		return true, nil
	}
}

// keepUnread stores a record of a version or class this build cannot read
// as it came, to hand it on and read it when this node runs that build.
func (n *Node) keepUnread(rec *contract.Record, raw []byte) error {
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	if err := putUnread(tx, rec, raw); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// noteHeld counts a record put off for the clock or an origin not known
// yet. A clock that is off is also said in the log, not only counted: it is
// the operator's to set right, and nothing else names the node.
func (n *Node) noteHeld(rec *contract.Record, cerr error, now time.Time) {
	if errors.Is(cerr, contract.ErrClock) {
		ratelog.Warn(n.log, "cluster: a record is put off, its time is ahead of this node's clock by more than a minute; set the clocks of the nodes right (NTP)",
			"from", n.PeerName(rec.Origin), "ahead", contract.HLCTime(rec.HLC).Sub(now).Round(time.Second).String())
	}
	n.Deferred.Add(1)
}

// readUnread looks again at the records this node keeps unread: a build
// before this one could not read their version or class. What this build
// reads is checked and applied like a record a member sent; what it still
// cannot read stays as it is. Called at the start, after the handlers of
// the classes are set.
func (n *Node) readUnread() error {
	raws, keys, err := n.unreadNow()
	if err != nil || len(raws) == 0 {
		return err
	}
	// As a resync: the vector says this node has these records.
	n.retake.Add(1)
	applied, _, err := n.takeRecords(raws, nil, true)
	n.retake.Add(-1)
	if err != nil {
		return err
	}
	// A record that is now the state replaced its own row. What lost against
	// a later record, or is refused for good, is of no use unread.
	for _, k := range keys {
		if _, err := n.db.Exec(`DELETE FROM records WHERE origin = ? AND seq = ? AND state = ?`, k.origin, int64(k.seq), stateUnread); err != nil {
			return err
		}
	}
	n.log.Info("cluster: records of a class or version an earlier build kept unread were read", "records", len(raws), "applied", applied)
	return nil
}

// unreadNow collects the records kept unread that this build reads: those
// whose version and class it knows and whose clock and origin pass. What it
// still cannot read and what may pass later stay unread.
func (n *Node) unreadNow() ([]json.RawMessage, []unreadKey, error) {
	rows, err := n.db.Query(`SELECT origin, seq, raw FROM records WHERE state = ? AND (expires_ms = 0 OR expires_ms > ?) ORDER BY hlc, origin, seq`, stateUnread, n.now().UnixMilli())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var raws []json.RawMessage
	var keys []unreadKey
	now := n.now()
	for rows.Next() {
		var k unreadKey
		var raw []byte
		if err := rows.Scan(&k.origin, &k.seq, &raw); err != nil {
			return nil, nil, err
		}
		if !n.readsUnread(raw, now) {
			continue
		}
		raws, keys = append(raws, raw), append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return raws, keys, nil
}

// readsUnread reports whether this build reads a record kept unread: its
// version and class are known, and its clock and origin are in order.
func (n *Node) readsUnread(raw []byte, now time.Time) bool {
	var rec contract.Record
	if json.Unmarshal(raw, &rec) != nil {
		return false
	}
	cerr := n.checkRecord(&rec, now)
	if errors.Is(cerr, contract.ErrVersion) || errors.Is(cerr, contract.ErrClass) {
		return false
	}
	// What may pass later (a clock ahead, an origin not known yet) stays
	// unread for the next start.
	return !errors.Is(cerr, contract.ErrClock) && !errors.Is(cerr, contract.ErrOrigin)
}

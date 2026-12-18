package cluster

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// carryFrom takes along what this node held in the group before: the
// records that are the state of every class but members, each signed anew
// for this group under this node's key with the clock it had, and the notes
// the node keeps next to its records (what of its own values it brought in
// step, how far it read the other nodes' events and requests). The bounds
// of a record hold as they did when it was taken.
func (s *state) carryFrom(old *state) (carried, skipped int, err error) {
	nowMS := s.now().UnixMilli()
	rows, err := old.db.Query(`SELECT class, state, expires_ms, raw FROM records WHERE class != ? AND class != ? ORDER BY hlc, origin, seq`, contract.ClassMembers, contract.RetiredClassBlocks)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	var seq int64
	if err := s.db.QueryRow(`SELECT seq FROM vector WHERE origin = ?`, s.id).Scan(&seq); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	c := &carryTx{s: s, seq: seq}
	var top uint64
	for rows.Next() {
		var class string
		var st int
		var expires int64
		var raw []byte
		if err := rows.Scan(&class, &st, &expires, &raw); err != nil {
			return carried, skipped, err
		}
		rec, ok := s.carryRecord(st, expires, raw, &c.seq, nowMS)
		if !ok {
			skipped++
			continue
		}
		if putOK, err := c.put(rec); err != nil {
			return carried, skipped, err
		} else if !putOK {
			skipped++
			continue
		}
		carried++
		top = max(top, rec.HLC)
	}
	if err := rows.Err(); err != nil {
		c.rollback()
		return carried, skipped, err
	}
	if err := c.flush(); err != nil {
		return carried, skipped, err
	}
	// The clock goes on after everything carried and after what this node
	// wrote before, and the notes come along.
	if err := s.finishCarry(old, top); err != nil {
		return carried, skipped, err
	}
	return carried, skipped, nil
}

// carryRecord signs the record held in the group before anew for this group
// under this node's key with the clock it had, and no bounds it lost. It
// reports ok false for a record that is left out: it is gone, it is of a
// version this build cannot read, or its payload or signature does not
// hold.
func (s *state) carryRecord(st int, expires int64, raw []byte, seq *int64, nowMS int64) (*contract.Record, bool) {
	var r contract.Record
	if st != stateWinner || (expires != 0 && expires < nowMS) || json.Unmarshal(raw, &r) != nil || r.V != contract.Version {
		return nil, false
	}
	data, err := r.Payload()
	if err != nil {
		return nil, false
	}
	rec := &contract.Record{V: contract.Version, Group: s.group, Class: r.Class, ID: r.ID, Origin: s.id, Seq: uint64(*seq) + 1, HLC: r.HLC, Deleted: r.Deleted, Expires: r.Expires}
	var payload any
	if data != nil {
		payload = json.RawMessage(data)
	}
	if err := rec.Sign(s.key, payload); err != nil {
		return nil, false
	}
	return rec, true
}

// carryBatch bounds the transaction of the carry-over: records are put into
// one transaction up to carryBatch of them, then it is committed with the
// sequence numbers it took.
type carryTx struct {
	s    *state
	seq  int64
	tx   *sql.Tx
	inTx int
}

// put writes rec as the state of its (class, id) in this node and takes the
// next sequence number for it: whatever the store makes of rec, this node
// took the number. It reports putOK false when rec could not even be written
// down, so the caller counts it as skipped.
func (b *carryTx) put(rec *contract.Record) (putOK bool, err error) {
	out, err := json.Marshal(rec)
	if err != nil {
		return false, nil
	}
	if b.tx == nil {
		if b.tx, err = b.s.db.Begin(); err != nil {
			return true, err
		}
	}
	if _, err := put(b.tx, rec, out); err != nil {
		b.rollback()
		return true, err
	}
	b.seq++
	b.inTx++
	if b.inTx >= carryBatch {
		return true, b.flush()
	}
	return true, nil
}

// flush ends the transaction of a batch, if one is open: the sequence
// numbers it took are recorded and the batch becomes the state of this node.
func (b *carryTx) flush() error {
	if b.tx == nil {
		return nil
	}
	if err := raiseVector(b.tx, b.s.id, uint64(b.seq)); err != nil {
		b.tx.Rollback()
		return err
	}
	err := b.tx.Commit()
	b.tx, b.inTx = nil, 0
	return err
}

// rollback drops the transaction of a batch, if one is open.
func (b *carryTx) rollback() {
	if b.tx != nil {
		b.tx.Rollback()
	}
}

// finishCarry lifts the clock of this node over everything carried and over
// what it wrote before, and copies the notes of how far it read the other
// nodes' events and requests into the new group.
func (s *state) finishCarry(old *state, top uint64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var last int64
	if err := old.db.QueryRow(`SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'hlc'`).Scan(&last); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var mine int64
	if err := tx.QueryRow(`SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'hlc'`).Scan(&mine); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := setMeta(tx, "hlc", []byte(fmt.Sprint(max(uint64(last), uint64(mine), top)))); err != nil {
		return err
	}
	if err := copyMarks(tx, old); err != nil {
		return err
	}
	return tx.Commit()
}

// copyMarks copies the notes the old group kept under mark: into tx.
func copyMarks(tx *sql.Tx, old *state) error {
	marks, err := old.db.Query(`SELECT k, v FROM meta WHERE k LIKE 'mark:%'`)
	if err != nil {
		return err
	}
	defer marks.Close()
	for marks.Next() {
		var k string
		var v []byte
		if err := marks.Scan(&k, &v); err != nil {
			return err
		}
		if err := setMeta(tx, k, v); err != nil {
			return err
		}
	}
	return marks.Err()
}

// entryCarry reports whether this node takes what it held along into the
// new group: a node that was removed from the group before starts in the
// new one with nothing: what it holds is of before its removal, and nobody
// vouches for it.
func entryCarry(old *state) (bool, error) {
	if v, err := old.meta("removed"); err == nil && len(v) > 0 {
		return false, nil
	}
	recs, _, err := old.winners(contract.ClassMembers)
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.ID == old.id && r.Deleted {
			return false, nil
		}
	}
	return true, nil
}

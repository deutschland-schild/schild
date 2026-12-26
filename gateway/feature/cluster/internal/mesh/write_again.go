package mesh

import (
	"database/sql"
	"encoding/json"
	"errors"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// ErrOutlived: this node holds a record of the row that has to stand against the write: its
// removal, or a later life of it (contract.Outlives). Nothing was written.
var ErrOutlived = errors.New("cluster: the row was deleted, or created again, after this one was created")

// heldRow is the record that is the state of rec's row, nil without one. It is asked for the
// things alone whose rows stay deleted, and costs nothing for every other record.
func heldRow(tx *sql.Tx, rec *contract.Record) (*contract.Record, error) {
	thing, ok := contract.ThingOf(rec.Class, rec.ID)
	if !ok || !contract.CreatedOnce(rec.Class, thing) {
		return nil, nil
	}
	var raw []byte
	err := tx.QueryRow(`SELECT raw FROM records WHERE class = ? AND id = ? AND state = ?`, rec.Class, rec.ID, stateWinner).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var held contract.Record
	return &held, json.Unmarshal(raw, &held)
}

// writeAgain looks at two records of one row, of which the later clock made one the state. When
// the other has to stand, this node writes it again with a new clock, in the same transaction:
// the state is the later clock's on every node, also on one of an earlier release, and what was
// deleted stays deleted. It returns the record it wrote, nil for none.
func (s *state) writeAgain(tx *sql.Tx, state, other *contract.Record) (*contract.Record, error) {
	if ends, ok := other.ExpiresAt(); ok && !ends.After(s.now()) || !contract.Outlives(other, state) {
		return nil, nil
	}
	data, err := other.Payload()
	if err != nil {
		return nil, err
	}
	return s.write(tx, other.Class, other.ID, other.Deleted, func(rec *contract.Record) error {
		rec.Expires = other.Expires // the time of the removal stays what it was
		return rec.SignRaw(s.key, data)
	})
}

package cluster

import (
	"encoding/json"
	"strconv"
	"time"
)

// EntryTombstoneKeep is how long the tombstone of an entry stays after the entry was removed:
// expires of a tombstone is the time of the removal and this.
const EntryTombstoneKeep = 30 * 24 * time.Hour

// createdColumn names the things whose rows are created once and stay deleted once deleted:
// thing -> place of created_ms in its row. The rest of the row can change, on two nodes at the
// same time, and a change made later than the deletion is no new account.
var createdColumn = map[string]int{"users": 3, "agent_tokens": 4}

// CreatedOnce reports whether the rows of a thing stay deleted once they are deleted.
func CreatedOnce(class, thing string) bool {
	_, is := createdColumn[thing]
	return is && class == ClassLogins
}

// CreatedOfRow is when the row of such a thing was created, in milliseconds since 1970; ok
// false: the row does not say so.
func CreatedOfRow(thing string, row []byte) (ms int64, ok bool) {
	at, is := createdColumn[thing]
	var columns []json.RawMessage
	if !is || json.Unmarshal(row, &columns) != nil || at >= len(columns) {
		return 0, false
	}
	ms, err := strconv.ParseInt(string(columns[at]), 10, 64)
	return ms, err == nil && ms >= 0
}

// WithCreated is the row with another time of its creation.
func WithCreated(thing string, row []byte, ms int64) ([]byte, error) {
	at, is := createdColumn[thing]
	var columns []json.RawMessage
	if err := json.Unmarshal(row, &columns); err != nil || !is || at >= len(columns) {
		return nil, ErrSchema
	}
	columns[at] = json.RawMessage(strconv.FormatInt(ms, 10))
	return json.Marshal(columns)
}

// RemovalExpires is expires of the tombstone of a row removed at the given time. A record
// carries whole seconds, so it is rounded up: what was there at the removal is older.
func RemovalExpires(removed time.Time) time.Time {
	return removed.Add(EntryTombstoneKeep + time.Second - time.Nanosecond).Truncate(time.Second)
}

// Generation tells the lives of a row apart: a row belongs to the life that began when it was
// created, and a tombstone ends every life that began up to the removal. ok false: the record is
// of another thing, or does not say it.
func Generation(r *Record) (ms int64, ok bool) {
	thing, is := ThingOf(r.Class, r.ID)
	if !is || !CreatedOnce(r.Class, thing) {
		return 0, false
	}
	if r.Deleted {
		expires, has := r.ExpiresAt()
		return expires.Add(-EntryTombstoneKeep).UnixMilli(), has && TimeText(expires) == r.Expires
	}
	v, err := DecodeValue(r)
	if err != nil {
		return 0, false
	}
	row, err := v.Bytes()
	if err != nil {
		return 0, false
	}
	return CreatedOfRow(thing, row)
}

// Outlives reports whether a must stand although b wins by its clock (Wins): b is a change of a
// row that a removed, or of an earlier life of the row, or a removal from before a was created.
// The node that sees both writes a again with a new clock (contracts/cluster.md section 3).
func Outlives(a, b *Record) bool {
	of, okA := Generation(a)
	other, okB := Generation(b)
	if !okA || !okB {
		return false
	}
	return of > other || of == other && a.Deleted && !b.Deleted
}

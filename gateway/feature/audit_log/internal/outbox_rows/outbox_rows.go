package outbox_rows

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// The rows of the audit log in schild.db. audit_log_tables defines their tables, and
// every function works in the transaction of its context (store.InTx).

// HasTables reports whether the file has the tables of the audit log. In a build that lacks the
// module a new file has none: the entries of a change are dropped there, and the change is made.
func HasTables(st *store.Store) bool { return st.HasTable("audit_outbox") }

// Schema of an entry.
const Schema = "schild.audit/0.1"

// TimeFormat of the times in an entry.
const TimeFormat = "2006-01-02T15:04:05Z"

// Keys of audit_state.
const (
	// NodeKey is where the gateway notes the name in its entries at each start, for the commands.
	NodeKey     = "node"
	auditLogKey = "log"
	// HadFile: this node had an audit.db once ("1").
	HadFile = "had_file"
	// ConfigDigestsKey: the key of the digests in audit_config, hex.
	ConfigDigestsKey = "config_key"
)

// WaitingEntry is an entry in the outbox.
type WaitingEntry struct {
	Seq    int64
	ID     string
	TimeMS int64
	Class  string
	Body   []byte
}

func newLogName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// State returns a value of audit_state, "" when it is not there.
func State(ctx context.Context, st *store.Store, k string) (string, error) {
	if !HasTables(st) {
		return "", nil
	}
	var v string
	err := st.Querier(ctx).QueryRowContext(ctx, `SELECT v FROM audit_state WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetState stores a value of audit_state.
func SetState(ctx context.Context, st *store.Store, k, v string) error {
	if !HasTables(st) {
		return nil
	}
	_, err := st.Querier(ctx).ExecContext(ctx, `INSERT INTO audit_state(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

// LogName returns the name of the log of this node and draws one when
// there is none yet.
func LogName(ctx context.Context, st *store.Store) (string, error) {
	var name string
	err := st.InTx(ctx, func(ctx context.Context) error {
		v, err := State(ctx, st, auditLogKey)
		if err != nil {
			return err
		}
		if v == "" {
			v = newLogName()
			if err := SetState(ctx, st, auditLogKey, v); err != nil {
				return err
			}
		}
		name = v
		return nil
	})
	return name, err
}

// StartNewLog starts a log under a new name: the numbers count from 1
// again. What waits in the outbox keeps its id.
func StartNewLog(ctx context.Context, st *store.Store) (string, error) {
	name := newLogName()
	err := st.InTx(ctx, func(ctx context.Context) error {
		if _, err := st.Querier(ctx).ExecContext(ctx, `DELETE FROM audit_state WHERE k LIKE 'n\_%' ESCAPE '\'`); err != nil {
			return err
		}
		return SetState(ctx, st, auditLogKey, name)
	})
	return name, err
}

// AdoptLog continues the log of an audit.db this schild.db does not
// know (a new schild.db next to an old audit.db): its name, and the numbers
// after the highest ones the file holds.
func AdoptLog(ctx context.Context, st *store.Store, name string, numbers map[string]int64) error {
	return st.InTx(ctx, func(ctx context.Context) error {
		if _, err := st.Querier(ctx).ExecContext(ctx, `DELETE FROM audit_state WHERE k LIKE 'n\_%' ESCAPE '\'`); err != nil {
			return err
		}
		for letter, n := range numbers {
			if err := SetState(ctx, st, "n_"+letter, strconv.FormatInt(n, 10)); err != nil {
				return err
			}
		}
		return SetState(ctx, st, auditLogKey, name)
	})
}

// RaiseNumbers moves the numbers of the log up to the ones given where
// they are lower: a schild.db from a backup next to a newer audit.db would
// draw ids the file already holds.
func RaiseNumbers(ctx context.Context, st *store.Store, numbers map[string]int64) error {
	return st.InTx(ctx, func(ctx context.Context) error {
		for letter, n := range numbers {
			v, err := State(ctx, st, "n_"+letter)
			if err != nil {
				return err
			}
			if have, _ := strconv.ParseInt(v, 10, 64); have >= n {
				continue
			}
			if err := SetState(ctx, st, "n_"+letter, strconv.FormatInt(n, 10)); err != nil {
				return err
			}
		}
		return nil
	})
}

// NextID draws the id of the next entry of a letter (k, a, r):
// <log>-<letter>-<number>, the number counted from 1 per log and letter.
// Called in the transaction that writes the entry, so a change that is
// rolled back leaves no hole.
func NextID(ctx context.Context, st *store.Store, letter string) (string, error) {
	var id string
	err := st.InTx(ctx, func(ctx context.Context) error {
		name, err := LogName(ctx, st)
		if err != nil {
			return err
		}
		v, err := State(ctx, st, "n_"+letter)
		if err != nil {
			return err
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		n++
		if err := SetState(ctx, st, "n_"+letter, strconv.FormatInt(n, 10)); err != nil {
			return err
		}
		id = name + "-" + letter + "-" + strconv.FormatInt(n, 10)
		return nil
	})
	return id, err
}

// Put writes an entry into the outbox.
func Put(ctx context.Context, st *store.Store, r WaitingEntry) error {
	_, err := st.Querier(ctx).ExecContext(ctx, `INSERT INTO audit_outbox(id, time_ms, class, body) VALUES(?, ?, ?, ?)`, r.ID, r.TimeMS, r.Class, r.Body)
	return err
}

// Waiting returns the entries that wait for audit.db, oldest first.
func Waiting(ctx context.Context, st *store.Store, limit int) ([]WaitingEntry, error) {
	rows, err := st.Querier(ctx).QueryContext(ctx, `SELECT seq, id, time_ms, class, body FROM audit_outbox ORDER BY seq LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WaitingEntry
	for rows.Next() {
		var r WaitingEntry
		if err := rows.Scan(&r.Seq, &r.ID, &r.TimeMS, &r.Class, &r.Body); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// WaitingBefore returns the entries that wait with a seq below before,
// newest first.
func WaitingBefore(ctx context.Context, st *store.Store, before int64, limit int) ([]WaitingEntry, error) {
	rows, err := st.Querier(ctx).QueryContext(ctx, `SELECT seq, id, time_ms, class, body FROM audit_outbox WHERE seq < ? ORDER BY seq DESC LIMIT ?`, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WaitingEntry
	for rows.Next() {
		var r WaitingEntry
		if err := rows.Scan(&r.Seq, &r.ID, &r.TimeMS, &r.Class, &r.Body); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountWaiting returns how many entries wait and the time of the oldest
// (0 without one).
func CountWaiting(ctx context.Context, st *store.Store) (n int, oldestMS int64, err error) {
	var oldest sql.NullInt64
	err = st.Querier(ctx).QueryRowContext(ctx, `SELECT COUNT(*), MIN(time_ms) FROM audit_outbox`).Scan(&n, &oldest)
	return n, oldest.Int64, err
}

// DeleteWaiting removes entries that are in audit.db now, or too old to
// be kept.
func DeleteWaiting(ctx context.Context, st *store.Store, ids []string) error {
	for len(ids) > 0 {
		n := min(len(ids), 500)
		args := make([]any, n)
		for i, id := range ids[:n] {
			args[i] = id
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", n), ",")
		if _, err := st.Querier(ctx).ExecContext(ctx, `DELETE FROM audit_outbox WHERE id IN (`+marks+`)`, args...); err != nil {
			return err
		}
		ids = ids[n:]
	}
	return nil
}

// ConfigDigests returns the digests of the configuration of a source
// (caddyfile) as they were when it was last applied.
func ConfigDigests(ctx context.Context, st *store.Store, source string) (map[string]string, error) {
	rows, err := st.Querier(ctx).QueryContext(ctx, `SELECT k, digest FROM audit_config WHERE source = ?`, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, d string
		if err := rows.Scan(&k, &d); err != nil {
			return nil, err
		}
		out[k] = d
	}
	return out, rows.Err()
}

// SetConfigDigests replaces the digests of a source.
func SetConfigDigests(ctx context.Context, st *store.Store, source string, digests map[string]string) error {
	return st.InTx(ctx, func(ctx context.Context) error {
		if _, err := st.Querier(ctx).ExecContext(ctx, `DELETE FROM audit_config WHERE source = ?`, source); err != nil {
			return err
		}
		keys := make([]string, 0, len(digests))
		for k := range digests {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, err := st.Querier(ctx).ExecContext(ctx, `INSERT INTO audit_config(source, k, digest) VALUES(?, ?, ?)`, source, k, digests[k]); err != nil {
				return err
			}
		}
		return nil
	})
}

// ClearConfigDigests forgets the digests of every source and their key: a new
// log draws a new key (ConfigDigestsKey), and the next start records the
// configuration as new.
func ClearConfigDigests(ctx context.Context, st *store.Store) error {
	return st.InTx(ctx, func(ctx context.Context) error {
		if _, err := st.Querier(ctx).ExecContext(ctx, `DELETE FROM audit_config`); err != nil {
			return err
		}
		_, err := st.Querier(ctx).ExecContext(ctx, `DELETE FROM audit_state WHERE k = ?`, ConfigDigestsKey)
		return err
	})
}

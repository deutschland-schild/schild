package store

import (
	"context"
	"database/sql"
	"time"
)

// The configuration change log of the chart annotations (v0.5, FEAT-04).

const websitesSchema = `
CREATE TABLE config_changes (
  time_ms INTEGER NOT NULL,
  mode_from TEXT NOT NULL DEFAULT '',
  mode_to TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL
);
CREATE INDEX config_changes_time ON config_changes(time_ms);
`

// ConfigChange is one entry of the configuration change log.
type ConfigChange struct {
	Time     time.Time
	ModeFrom string
	ModeTo   string
	SHA256   string
}

// AddConfigChange appends to the change log (kept at most 1000 entries).
func (s *Store) AddConfigChange(ctx context.Context, c ConfigChange) error {
	if _, err := s.q(ctx).ExecContext(ctx, `INSERT INTO config_changes(time_ms, mode_from, mode_to, sha256) VALUES(?, ?, ?, ?)`, Millis(c.Time), c.ModeFrom, c.ModeTo, c.SHA256); err != nil {
		return err
	}
	_, err := s.q(ctx).ExecContext(ctx, `DELETE FROM config_changes WHERE rowid NOT IN (SELECT rowid FROM config_changes ORDER BY time_ms DESC LIMIT 1000)`)
	return err
}

// LastConfigChange returns the newest entry (ErrNotFound for none).
func (s *Store) LastConfigChange(ctx context.Context) (*ConfigChange, error) {
	var c ConfigChange
	var t int64
	err := s.q(ctx).QueryRowContext(ctx, `SELECT time_ms, mode_from, mode_to, sha256 FROM config_changes ORDER BY time_ms DESC LIMIT 1`).Scan(&t, &c.ModeFrom, &c.ModeTo, &c.SHA256)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.Time = FromMillis(t)
	return &c, nil
}

// ConfigChanges lists the entries with time in [from, to), oldest first.
func (s *Store) ConfigChanges(ctx context.Context, from, to time.Time, max int) ([]ConfigChange, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT time_ms, mode_from, mode_to, sha256 FROM config_changes WHERE time_ms >= ? AND time_ms < ? ORDER BY time_ms LIMIT ?`, Millis(from), Millis(to), max)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConfigChange
	for rows.Next() {
		var c ConfigChange
		var t int64
		if err := rows.Scan(&t, &c.ModeFrom, &c.ModeTo, &c.SHA256); err != nil {
			return nil, err
		}
		c.Time = FromMillis(t)
		out = append(out, c)
	}
	return out, rows.Err()
}

// AgentCallsInRange lists agent API calls with time in [from, to), newest
// first, after the cursor (beforeSeq; 0 = from the top), optionally of one
// token (index agent_calls_time).
func (s *Store) AgentCallsInRange(ctx context.Context, from, to time.Time, token string, beforeSeq int64, max int) ([]AgentCall, []int64, error) {
	q := `SELECT seq, token_id, time_ms, op, status, rows, bytes FROM agent_calls WHERE time_ms >= ? AND time_ms < ?`
	args := []any{Millis(from), Millis(to)}
	if token != "" {
		q += ` AND token_id = ?`
		args = append(args, token)
	}
	if beforeSeq > 0 {
		q += ` AND seq < ?`
		args = append(args, beforeSeq)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, max)
	rows, err := s.q(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []AgentCall
	var seqs []int64
	for rows.Next() {
		var c AgentCall
		var seq, t int64
		if err := rows.Scan(&seq, &c.TokenID, &t, &c.Op, &c.Status, &c.Rows, &c.Bytes); err != nil {
			return nil, nil, err
		}
		c.Time = FromMillis(t)
		out = append(out, c)
		seqs = append(seqs, seq)
	}
	return out, seqs, rows.Err()
}

// LastAgentUse returns the newest call time per token.
func (s *Store) LastAgentUse(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT token_id, MAX(time_ms) FROM agent_calls GROUP BY token_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var t int64
		if err := rows.Scan(&id, &t); err != nil {
			return nil, err
		}
		out[id] = FromMillis(t)
	}
	return out, rows.Err()
}

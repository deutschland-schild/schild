package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"
)

// v0.4 (FEAT-11, FEAT-13): tokens and call log of the read-only agent API, the
// gateway-local pseudonym key, and the bounded time-range reads it serves.

const agentSchema = `
CREATE TABLE agent_tokens (
  id TEXT PRIMARY KEY,
  hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  revoked_ms INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE agent_calls (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  token_id TEXT NOT NULL,
  time_ms INTEGER NOT NULL,
  op TEXT NOT NULL,
  status INTEGER NOT NULL,
  rows INTEGER NOT NULL,
  bytes INTEGER NOT NULL,
  n INTEGER NOT NULL
);
CREATE INDEX agent_calls_time ON agent_calls(time_ms);
`

// agentCallsMax bounds the call log on its own: it is a ring of the newest
// rows, whatever log_days says. Refused calls are one row per token and
// minute, so a flood of 429s cannot fill it, and the size cap of the
// retention trims the call log before it deletes a single event (FEAT-11
// measurement: 240 000 refused calls wrote 240 000 rows and the size cap
// then deleted every event).
const agentCallsMax = 50000

// AgentToken is a stored token (the token itself is never stored).
type AgentToken struct {
	ID        string
	Hash      string
	Scope     string
	Label     string
	Created   time.Time
	Expires   time.Time
	RevokedAt time.Time
}

// Active reports whether the token may be used at now.
func (t *AgentToken) Active(now time.Time) bool {
	return t.RevokedAt.IsZero() && now.Before(t.Expires)
}

// AddAgentToken stores a new token.
func (s *Store) AddAgentToken(ctx context.Context, t AgentToken) error {
	_, err := s.q(ctx).ExecContext(ctx, `INSERT INTO agent_tokens(id, hash, scope, label, created_ms, expires_ms) VALUES(?, ?, ?, ?, ?, ?)`,
		t.ID, t.Hash, t.Scope, t.Label, Millis(t.Created), Millis(t.Expires))
	return err
}

func scanToken(sc interface{ Scan(...any) error }) (*AgentToken, error) {
	var t AgentToken
	var c, e, r int64
	if err := sc.Scan(&t.ID, &t.Hash, &t.Scope, &t.Label, &c, &e, &r); err != nil {
		return nil, err
	}
	t.Created, t.Expires = FromMillis(c), FromMillis(e)
	if r != 0 {
		t.RevokedAt = FromMillis(r)
	}
	return &t, nil
}

const tokenCols = "id, hash, scope, label, created_ms, expires_ms, revoked_ms"

// AgentTokenByHash finds a token by the SHA-256 of its secret.
func (s *Store) AgentTokenByHash(ctx context.Context, hash string) (*AgentToken, error) {
	t, err := scanToken(s.q(ctx).QueryRowContext(ctx, `SELECT `+tokenCols+` FROM agent_tokens WHERE hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// ListAgentTokens returns every token, newest first.
func (s *Store) ListAgentTokens(ctx context.Context) ([]AgentToken, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT `+tokenCols+` FROM agent_tokens ORDER BY created_ms DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// RevokeAgentToken revokes a token by id (ErrNotFound if unknown or already revoked).
func (s *Store) RevokeAgentToken(ctx context.Context, id string, at time.Time) error {
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE agent_tokens SET revoked_ms = ? WHERE id = ? AND revoked_ms = 0`, Millis(at), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AgentCall is one entry of the call log. Count > 1 aggregates refused
// calls of one token in one minute (Time is the minute).
type AgentCall struct {
	TokenID string
	Time    time.Time
	Op      string
	Status  int
	Rows    int
	Bytes   int64
	Count   int
}

// LogAgentCalls appends calls to the call log and keeps only the newest
// agentCallsMax rows.
func (s *Store) LogAgentCalls(ctx context.Context, calls []AgentCall) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, c := range calls {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_calls(token_id, time_ms, op, status, rows, bytes, n) VALUES(?, ?, ?, ?, ?, ?, ?)`,
			c.TokenID, Millis(c.Time), c.Op, c.Status, c.Rows, c.Bytes, max(1, c.Count)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_calls WHERE seq <= (SELECT MAX(seq) FROM agent_calls) - ?`, agentCallsMax); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAgentCalls returns the newest calls (all tokens when tokenID is "").
func (s *Store) ListAgentCalls(ctx context.Context, tokenID string, limit int) ([]AgentCall, error) {
	q := `SELECT token_id, time_ms, op, status, rows, bytes, n FROM agent_calls`
	args := []any{}
	if tokenID != "" {
		q += ` WHERE token_id = ?`
		args = append(args, tokenID)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.q(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentCall
	for rows.Next() {
		var c AgentCall
		var t int64
		if err := rows.Scan(&c.TokenID, &t, &c.Op, &c.Status, &c.Rows, &c.Bytes, &c.Count); err != nil {
			return nil, err
		}
		c.Time = FromMillis(t)
		out = append(out, c)
	}
	return out, rows.Err()
}

// PruneAgentCalls deletes call log entries older than before.
func (s *Store) PruneAgentCalls(ctx context.Context, before time.Time) error {
	_, err := s.q(ctx).ExecContext(ctx, `DELETE FROM agent_calls WHERE time_ms < ?`, Millis(before))
	return err
}

// AgentPseudonymKey is the key of schild.db with that of the client pseudonyms.
const AgentPseudonymKey = "agent_pseudonym_key_v1"

// PseudonymKey returns the gateway-local key of client pseudonyms, creating
// it on first use. It never leaves the gateway, but for the others of its group.
func (s *Store) PseudonymKey(ctx context.Context) ([]byte, error) {
	if v, err := s.Get(ctx, AgentPseudonymKey); err == nil && len(v) == 32 {
		return v, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if _, err := s.q(ctx).ExecContext(ctx, `INSERT OR IGNORE INTO kv(k, v) VALUES(?, ?)`, AgentPseudonymKey, k); err != nil {
		return nil, err
	}
	return s.Get(ctx, AgentPseudonymKey)
}

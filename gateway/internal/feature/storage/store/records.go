package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// ---------------------------------------------------------------- exceptions

// Exception lets one client past the sources that blocked an incident.
type Exception struct {
	IP       string
	Sources  []string
	Expires  time.Time
	Incident string
}

// AddException stores an exception.
func (s *Store) AddException(ctx context.Context, e Exception) error {
	_, err := s.q(ctx).ExecContext(ctx, "INSERT INTO exceptions(ip, sources, expires_ms, incident) VALUES(?,?,?,?)", e.IP, JoinList(e.Sources), Millis(e.Expires), e.Incident)
	return err
}

// ActiveExceptions returns all unexpired exceptions.
func (s *Store) ActiveExceptions(ctx context.Context, now time.Time) ([]Exception, error) {
	rows, err := s.q(ctx).QueryContext(ctx, "SELECT ip, sources, expires_ms, incident FROM exceptions WHERE expires_ms > ?", Millis(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Exception
	for rows.Next() {
		var e Exception
		var src string
		var exp int64
		if err := rows.Scan(&e.IP, &src, &exp, &e.Incident); err != nil {
			return nil, err
		}
		e.Sources, e.Expires = SplitList(src), FromMillis(exp)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- allowlist

// AllowEntry is one allowlist entry (local only, never sent).
// Website is empty for operator entries (gateway-wide) and names one website
// for website-scoped own IPs (FEAT-04/ADR-0009, always level no_block).
type AllowEntry struct {
	ID        string
	Website   string
	IP        string
	CIDR      string
	Host      string
	Label     string
	Level     string // no_block | bypass_waf
	Expires   string // "never" or timestamp
	CreatedAt time.Time
	Source    string // config | dashboard | cli | integration
}

// AuditState is an own IP as the audit log records it (allowlist.add,
// allowlist.remove).
func (e *AllowEntry) AuditState() map[string]any {
	m := map[string]any{"label": e.Label, "level": e.Level, "expires": e.Expires}
	if e.Expires == "" {
		m["expires"] = "never"
	}
	for k, v := range map[string]string{"ip": e.IP, "cidr": e.CIDR, "host": e.Host} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func bumpAllowVersion(ctx context.Context, x execer) error {
	_, err := x.ExecContext(ctx, `INSERT INTO kv(k, v) VALUES('allow_version', '1')
		ON CONFLICT(k) DO UPDATE SET v = CAST(CAST(v AS INTEGER) + 1 AS TEXT)`)
	return err
}

// AllowVersion changes whenever the allowlist changes (also from the CLI in
// another process), so the proxy can reload it cheaply.
func (s *Store) AllowVersion(ctx context.Context) int64 {
	var v string
	if err := s.q(ctx).QueryRowContext(ctx, "SELECT CAST(v AS TEXT) FROM kv WHERE k = 'allow_version'").Scan(&v); err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

// ListAllow returns all stored entries, oldest first.
func (s *Store) ListAllow(ctx context.Context) ([]AllowEntry, error) {
	rows, err := s.q(ctx).QueryContext(ctx, "SELECT id, ip, cidr, host, label, level, expires, created_ms, source FROM allowlist ORDER BY created_ms, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AllowEntry
	for rows.Next() {
		var e AllowEntry
		var c int64
		if err := rows.Scan(&e.ID, &e.IP, &e.CIDR, &e.Host, &e.Label, &e.Level, &e.Expires, &c, &e.Source); err != nil {
			return nil, err
		}
		e.CreatedAt = FromMillis(c)
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetAllow returns one entry, ErrNotFound without it.
func (s *Store) GetAllow(ctx context.Context, id string) (*AllowEntry, error) {
	var e AllowEntry
	var created int64
	err := s.q(ctx).QueryRowContext(ctx, "SELECT id, ip, cidr, host, label, level, expires, created_ms, source FROM allowlist WHERE id = ?", id).
		Scan(&e.ID, &e.IP, &e.CIDR, &e.Host, &e.Label, &e.Level, &e.Expires, &created, &e.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.CreatedAt = FromMillis(created)
	return &e, nil
}

// AddAllow stores an entry.
func (s *Store) AddAllow(ctx context.Context, e *AllowEntry) error {
	if e.ID == "" {
		e.ID = NewID("al_")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO allowlist(id, ip, cidr, host, label, level, expires, created_ms, source) VALUES(?,?,?,?,?,?,?,?,?)",
		e.ID, e.IP, e.CIDR, e.Host, e.Label, e.Level, e.Expires, Millis(e.CreatedAt), e.Source); err != nil {
		return err
	}
	if err := bumpAllowVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteAllow removes an entry (not config entries).
func (s *Store) DeleteAllow(ctx context.Context, id string) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, "DELETE FROM allowlist WHERE id = ? AND source != 'config'", id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := bumpAllowVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------------------------------------------------------------- users and sessions

// User is a dashboard user.
type User struct {
	Name string
	Hash string
	Role string
}

// GetUser loads a user.
func (s *Store) GetUser(ctx context.Context, name string) (*User, error) {
	var u User
	err := s.q(ctx).QueryRowContext(ctx, "SELECT name, hash, role FROM users WHERE name = ?", name).Scan(&u.Name, &u.Hash, &u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// HasUsers reports whether any password is set.
func (s *Store) HasUsers(ctx context.Context) bool {
	var n int
	_ = s.q(ctx).QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n > 0
}

// CreateFirstUser inserts the first admin only if no user exists yet.
func (s *Store) CreateFirstUser(ctx context.Context, u User) error {
	r, err := s.q(ctx).ExecContext(ctx, "INSERT INTO users(name, hash, role, created_ms) SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users)",
		u.Name, u.Hash, u.Role, Millis(time.Now()))
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return errors.New("store: a user exists already")
	}
	return nil
}

// SetPassword replaces a user's hash and ends all of their sessions.
func (s *Store) SetPassword(ctx context.Context, name, hash string) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE users SET hash = ? WHERE name = ?", hash, name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user = ?", name); err != nil {
		return err
	}
	return tx.Commit()
}

// Session is a dashboard session.
type Session struct {
	TokenHash string
	User      string
	CSRF      string
	Created   time.Time
	Expires   time.Time
}

// CreateSession stores a session.
func (s *Store) CreateSession(ctx context.Context, se Session) error {
	_, err := s.q(ctx).ExecContext(ctx, "INSERT INTO sessions(token_hash, user, csrf, created_ms, expires_ms) VALUES(?,?,?,?,?)",
		se.TokenHash, se.User, se.CSRF, Millis(se.Created), Millis(se.Expires))
	return err
}

// GetSession loads an unexpired session.
func (s *Store) GetSession(ctx context.Context, tokenHash string, now time.Time) (*Session, error) {
	var se Session
	var c, e int64
	err := s.q(ctx).QueryRowContext(ctx, "SELECT token_hash, user, csrf, created_ms, expires_ms FROM sessions WHERE token_hash = ? AND expires_ms > ?",
		tokenHash, Millis(now)).Scan(&se.TokenHash, &se.User, &se.CSRF, &c, &e)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	se.Created, se.Expires = FromMillis(c), FromMillis(e)
	return &se, nil
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.q(ctx).ExecContext(ctx, "DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	return err
}

// ---------------------------------------------------------------- summaries

// SummaryKey is one hourly counter cell (no IP).
type SummaryKey struct {
	Hour    int64 // unix hour
	Outcome string
	Country string
}

// AddSummaries reports whether the caller can safely retry a failed write.
// Once Commit was attempted its outcome may be unknown.
func (s *Store) AddSummaries(ctx context.Context, counts map[SummaryKey]int) (retry bool, err error) {
	if len(counts) == 0 {
		return false, nil
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return true, err
	}
	defer tx.Rollback()
	for k, n := range counts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO summaries(hour, outcome, country, count) VALUES(?,?,?,?)
			ON CONFLICT(hour, outcome, country) DO UPDATE SET count = count + excluded.count`, k.Hour, k.Outcome, k.Country, n); err != nil {
			return true, err
		}
	}
	return false, tx.Commit()
}

// SummaryTotals sums counts per outcome since a time.
func (s *Store) SummaryTotals(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.q(ctx).QueryContext(ctx, "SELECT outcome, SUM(count) FROM summaries WHERE hour >= ? GROUP BY outcome", since.Unix()/3600)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var o string
		var n int
		if err := rows.Scan(&o, &n); err != nil {
			return nil, err
		}
		out[o] = n
	}
	return out, rows.Err()
}

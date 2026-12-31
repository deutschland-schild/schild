package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
)

// ---------------------------------------------------------------- exceptions

// Exception lets one client past the sources that blocked an incident.
type Exception struct {
	IP       string
	Sources  []decisions.Source
	Expires  time.Time
	Incident decisions.Incident
}

// AddException stores an exception.
func (s *Store) AddException(ctx context.Context, e Exception) error {
	_, err := s.q(ctx).ExecContext(ctx, "INSERT INTO exceptions(ip, sources, expires_ms, incident) VALUES(?,?,?,?)", e.IP, joinSources(e.Sources), Millis(e.Expires), e.Incident)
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
		e.Sources, e.Expires = splitSources(src), FromMillis(exp)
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
	Level     allow.Level
	Quiet     bool
	Expires   allow.Expiry
	CreatedAt time.Time
	Source    author.Kind // config | dashboard | cli | integration
}

// AuditState is an own IP as the audit log records it (allowlist.add,
// allowlist.update, allowlist.remove).
func (e *AllowEntry) AuditState() map[string]any {
	m := map[string]any{"label": e.Label, "level": e.Level, "expires": e.Expires}
	if e.Quiet {
		m["quiet"] = true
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
	rows, err := s.q(ctx).QueryContext(ctx, "SELECT id, ip, cidr, host, label, level, expires, created_ms, source, quiet FROM allowlist ORDER BY created_ms, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AllowEntry
	for rows.Next() {
		var e AllowEntry
		var c int64
		var quiet int
		if err := rows.Scan(&e.ID, &e.IP, &e.CIDR, &e.Host, &e.Label, &e.Level, &e.Expires, &c, &e.Source, &quiet); err != nil {
			return nil, err
		}
		e.CreatedAt = FromMillis(c)
		e.Quiet = quiet != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetAllow returns one entry, ErrNotFound without it.
func (s *Store) GetAllow(ctx context.Context, id string) (*AllowEntry, error) {
	var e AllowEntry
	var created int64
	var quiet int
	err := s.q(ctx).QueryRowContext(ctx, "SELECT id, ip, cidr, host, label, level, expires, created_ms, source, quiet FROM allowlist WHERE id = ?", id).
		Scan(&e.ID, &e.IP, &e.CIDR, &e.Host, &e.Label, &e.Level, &e.Expires, &created, &e.Source, &quiet)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.CreatedAt = FromMillis(created)
	e.Quiet = quiet != 0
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
	quiet := 0
	if e.Quiet {
		quiet = 1
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO allowlist(id, ip, cidr, host, label, level, expires, created_ms, source, quiet) VALUES(?,?,?,?,?,?,?,?,?,?)",
		e.ID, e.IP, e.CIDR, e.Host, e.Label, e.Level, e.Expires, Millis(e.CreatedAt), e.Source, quiet); err != nil {
		return err
	}
	if err := bumpAllowVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateAllow updates an existing stored allowlist entry (not config entries),
// preserving its id, created_at and source. Returns ErrNotFound when no
// non-config entry has e.ID.
func (s *Store) UpdateAllow(ctx context.Context, e *AllowEntry) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	quiet := 0
	if e.Quiet {
		quiet = 1
	}
	r, err := tx.ExecContext(ctx,
		"UPDATE allowlist SET ip = ?, cidr = ?, host = ?, label = ?, level = ?, expires = ?, quiet = ? WHERE id = ? AND source != 'config'",
		e.IP, e.CIDR, e.Host, e.Label, e.Level, e.Expires, quiet, e.ID)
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

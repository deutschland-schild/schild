package impl

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

// schema of the gateway's host state. It lives in the same SQLite file as
// the rest of schild (store.Store.DB()) in tables of its own. Nothing in
// these tables is ever sent anywhere.
const hostTablesSchema = `
CREATE TABLE IF NOT EXISTS host_agents (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  keyid TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL UNIQUE,
  fingerprint TEXT NOT NULL,
  status TEXT NOT NULL,
  source TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  confirmed_ms INTEGER NOT NULL DEFAULT 0,
  revoked_ms INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS host_enrolments (
  code_hash TEXT PRIMARY KEY,
  label TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  used_ms INTEGER NOT NULL DEFAULT 0,
  agent_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS host_reports (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  host_id TEXT NOT NULL,
  report_id TEXT NOT NULL UNIQUE,
  started_ms INTEGER NOT NULL,
  received_ms INTEGER NOT NULL,
  critical INTEGER NOT NULL, high INTEGER NOT NULL, medium INTEGER NOT NULL, low INTEGER NOT NULL, info INTEGER NOT NULL,
  unreadable INTEGER NOT NULL,
  body BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS host_reports_host ON host_reports(host_id, started_ms);
CREATE TABLE IF NOT EXISTS host_rejects (
  host_id TEXT PRIMARY KEY,
  at_ms INTEGER NOT NULL,
  code TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agent_nonces (
  nonce TEXT PRIMARY KEY,
  digest TEXT NOT NULL,
  expires_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS host_peers (
  node_id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  digest TEXT NOT NULL,
  updated_ms INTEGER NOT NULL
);
`

const acceptedTableSchema = `
CREATE TABLE IF NOT EXISTS host_accepted (
  host_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  accepted_ms INTEGER NOT NULL,
  PRIMARY KEY (host_id, finding_id, subject)
);
`

// storedAgent is one row of host_agents.
type storedAgent struct {
	ID, Hostname, Label, KeyID, PublicKey, Fingerprint, Status, Source, Note string
	Created, Confirmed, Revoked                                              time.Time
}

// storedReport is one kept report without the body.
type storedReport struct {
	ReportID          string
	Started, Received time.Time
	Counts            servercheck.SeverityCounts
	Unreadable        int64
}

const agentColumns = "id, hostname, label, keyid, public_key, fingerprint, status, source, created_ms, confirmed_ms, revoked_ms, note"

var errNotFound = errors.New("hosts: not found")

func (m *HostInventory) storedAgents(ctx context.Context) ([]*storedAgent, error) {
	rows, err := m.db.QueryContext(ctx, "SELECT "+agentColumns+" FROM host_agents ORDER BY hostname, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*storedAgent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (m *HostInventory) storedAgentBy(ctx context.Context, where string, arg any) (*storedAgent, error) {
	a, err := scanAgent(m.db.QueryRowContext(ctx, "SELECT "+agentColumns+" FROM host_agents WHERE "+where+" = ?", arg))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	return a, err
}

func scanAgent(sc interface{ Scan(...any) error }) (*storedAgent, error) {
	var a storedAgent
	var c, cf, rv int64
	if err := sc.Scan(&a.ID, &a.Hostname, &a.Label, &a.KeyID, &a.PublicKey, &a.Fingerprint, &a.Status, &a.Source, &c, &cf, &rv, &a.Note); err != nil {
		return nil, err
	}
	a.Created, a.Confirmed, a.Revoked = fromMillis(c), fromMillis(cf), fromMillis(rv)
	return &a, nil
}

func (m *HostInventory) reportHistory(ctx context.Context, hostID string, limit int) ([]storedReport, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT report_id, started_ms, received_ms, critical, high, medium, low, info, unreadable
		FROM host_reports WHERE host_id = ? ORDER BY started_ms DESC, seq DESC LIMIT ?`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedReport
	for rows.Next() {
		var r storedReport
		var s, rc int64
		if err := rows.Scan(&r.ReportID, &s, &rc, &r.Counts.Critical, &r.Counts.High, &r.Counts.Medium, &r.Counts.Low, &r.Counts.Info, &r.Unreadable); err != nil {
			return nil, err
		}
		r.Started, r.Received = fromMillis(s), fromMillis(rc)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (m *HostInventory) newestReport(ctx context.Context, hostID string) ([]byte, error) {
	var b []byte
	err := m.db.QueryRowContext(ctx, "SELECT body FROM host_reports WHERE host_id = ? ORDER BY started_ms DESC, seq DESC LIMIT 1", hostID).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

// dropOldReports keeps the newest keep reports of a host.
func (m *HostInventory) dropOldReports(ctx context.Context, hostID string, keep int) error {
	_, err := m.db.ExecContext(ctx, `DELETE FROM host_reports WHERE host_id = ? AND seq NOT IN
		(SELECT seq FROM host_reports WHERE host_id = ? ORDER BY started_ms DESC, seq DESC LIMIT ?)`, hostID, hostID, keep)
	return err
}

func (m *HostInventory) lastRejected(ctx context.Context, hostID string) (*Rejected, error) {
	var at int64
	var r Rejected
	err := m.db.QueryRowContext(ctx, "SELECT at_ms, code, detail FROM host_rejects WHERE host_id = ?", hostID).Scan(&at, &r.Code, &r.Detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.At = formatTime(fromMillis(at))
	return &r, nil
}

func (m *HostInventory) recordReject(ctx context.Context, hostID, code, detail string) {
	if len(detail) > 300 {
		detail = detail[:300]
	}
	_, err := m.db.ExecContext(ctx, `INSERT INTO host_rejects(host_id, at_ms, code, detail) VALUES(?, ?, ?, ?)
		ON CONFLICT(host_id) DO UPDATE SET at_ms = excluded.at_ms, code = excluded.code, detail = excluded.detail`, hostID, toMillis(m.now()), code, detail)
	if err != nil {
		ratelog.Warn(m.log, "record rejected agent delivery", "err", err)
	}
}

// expireNonces drops nonces outside the replay window.
func (m *HostInventory) expireNonces(ctx context.Context) {
	if _, err := m.db.ExecContext(ctx, "DELETE FROM agent_nonces WHERE expires_ms < ?", toMillis(m.now())); err != nil && ctx.Err() == nil {
		ratelog.Warn(m.log, "expire agent nonces", "err", err)
	}
}

func (m *HostInventory) nonceDigest(ctx context.Context, nonce string) (string, bool) {
	var d string
	err := m.db.QueryRowContext(ctx, "SELECT digest FROM agent_nonces WHERE nonce = ?", nonce).Scan(&d)
	return d, err == nil
}

func toMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMillis(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func formatTimeOrNil(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := formatTime(t)
	return &s
}

package internal

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/feature/server_check"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/checked_hosts"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/host_check"
)

// Accepted findings (FEAT-16). An admin marks an open finding of a host as
// accepted, for example a port that a firewall in front of the server
// closes, which the check on the host cannot see. The stored report is
// never changed: the acceptance lives in a table of its own and is applied
// when the gateway counts the findings of the newest report.
//
// It holds for later reports as long as the finding keeps its check id
// and subject and does not come back with a higher severity than the one
// that was accepted. Like the reports, it never leaves this gateway.

// maxAcceptedPerHost bounds the accepted findings of one host.
const maxAcceptedPerHost = 200

type findingKey struct{ id, subject string }

type storedAcceptance struct {
	key        findingKey
	severity   string
	note       string
	acceptedMS int64
}

// reportFinding is what counting needs of a finding.
type reportFinding struct {
	ID       string  `json:"id"`
	Subject  *string `json:"subject"`
	Severity string  `json:"severity"`
	Status   string  `json:"status"`
}

func (f reportFinding) key() findingKey {
	k := findingKey{id: f.ID}
	if f.Subject != nil {
		k.subject = *f.Subject
	}
	return k
}

func reportFindings(body []byte) []reportFinding {
	var r struct {
		Findings []reportFinding `json:"findings"`
	}
	if body == nil || json.Unmarshal(body, &r) != nil {
		return nil
	}
	return r.Findings
}

func (m *HostInventory) storedAcceptances(ctx context.Context, hostID string) ([]storedAcceptance, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT finding_id, subject, severity, note, accepted_ms FROM host_accepted
		WHERE host_id = ? ORDER BY accepted_ms DESC, finding_id, subject`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedAcceptance
	for rows.Next() {
		var r storedAcceptance
		if err := rows.Scan(&r.key.id, &r.key.subject, &r.severity, &r.note, &r.acceptedMS); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// acceptanceCovers reports whether an acceptance at severity accepted covers a
// finding of severity now: the same or lower, never higher.
func acceptanceCovers(accepted, now string) bool {
	return host_check.SeverityRank(now) <= host_check.SeverityRank(accepted)
}

// countWithoutAccepted counts the open findings of a report without the accepted
// ones and returns the keys of the acceptances in force.
func countWithoutAccepted(body []byte, rows []storedAcceptance) (server_check.SeverityCounts, map[findingKey]bool) {
	by := make(map[findingKey]string, len(rows))
	for _, r := range rows {
		by[r.key] = r.severity
	}
	var c server_check.SeverityCounts
	active := map[findingKey]bool{}
	for _, f := range reportFindings(body) {
		if f.Status != "finding" {
			continue
		}
		if sev, ok := by[f.key()]; ok && acceptanceCovers(sev, f.Severity) {
			active[f.key()] = true
			continue
		}
		switch f.Severity {
		case "critical":
			c.Critical++
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		default:
			c.Info++
		}
	}
	return c, active
}

// acceptedFindings returns the accepted findings of a host, newest first, each with whether it is in force for the newest report.
func (m *HostInventory) acceptedFindings(ctx context.Context, hostID string, body []byte) ([]checked_hosts.AcceptedFinding, error) {
	rows, err := m.storedAcceptances(ctx, hostID)
	if err != nil {
		return nil, err
	}
	_, active := countWithoutAccepted(body, rows)
	var out []checked_hosts.AcceptedFinding
	for _, r := range rows {
		out = append(out, checked_hosts.AcceptedFinding{ID: r.key.id, Subject: r.key.subject, Severity: r.severity, Note: r.note,
			AcceptedAt: fromMillis(r.acceptedMS), Active: active[r.key]})
	}
	return out, nil
}

// AcceptFinding marks an open finding of the newest report of a host as
// accepted. The severity comes from the report, never from the caller. subject is "" for a
// finding without one. It returns ErrNotFound without such a host or finding, and
// ErrTooManyAccepted.
func (m *HostInventory) AcceptFinding(ctx context.Context, hostID, id, subject, note string) (*checked_hosts.HostDetail, error) {
	if err := m.hostExists(ctx, hostID); err != nil {
		return nil, err
	}
	body, err := m.newestReport(ctx, hostID)
	if err != nil {
		return nil, err
	}
	severity := ""
	for _, f := range reportFindings(body) {
		if f.Status == "finding" && f.key() == (findingKey{id, subject}) {
			severity = f.Severity
		}
	}
	if severity == "" {
		return nil, checked_hosts.ErrNotFound
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var n, have int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM host_accepted WHERE host_id = ?", hostID).Scan(&n); err != nil {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM host_accepted WHERE host_id = ? AND finding_id = ? AND subject = ?", hostID, id, subject).Scan(&have); err != nil {
		return nil, err
	}
	if have == 0 && n >= maxAcceptedPerHost {
		return nil, checked_hosts.ErrTooManyAccepted
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_accepted(host_id, finding_id, subject, severity, note, accepted_ms) VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(host_id, finding_id, subject) DO UPDATE SET severity = excluded.severity, note = excluded.note, accepted_ms = excluded.accepted_ms`,
		hostID, id, subject, severity, note, toMillis(m.now())); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return m.Host(ctx, hostID)
}

// ReopenFinding takes an acceptance back. It returns ErrNotFound without one.
func (m *HostInventory) ReopenFinding(ctx context.Context, hostID, id, subject string) (*checked_hosts.HostDetail, error) {
	if err := m.hostExists(ctx, hostID); err != nil {
		return nil, err
	}
	res, err := m.db.ExecContext(ctx, "DELETE FROM host_accepted WHERE host_id = ? AND finding_id = ? AND subject = ?", hostID, id, subject)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, checked_hosts.ErrNotFound
	}
	return m.Host(ctx, hostID)
}

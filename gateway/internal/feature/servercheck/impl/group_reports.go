package impl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_check"
)

// Reports of the other gateways and accepted findings of the group (FEAT-15, FEAT-16).
// Each gateway in a cluster keeps the newest local host-check report of every
// other gateway under host_id = <member node id> (role: gateway). Reports pass
// the same size, schema and forbidden-content checks as local reports.

type storedPeer struct {
	NodeID, Hostname, Digest string
	UpdatedMS                int64
}

type groupAcceptance struct {
	Severity   string `json:"severity"`
	Note       string `json:"note,omitempty"`
	AcceptedMS int64  `json:"accepted_ms"`
}

var peerNodeIDRe = regexp.MustCompile(`^n-[0-9a-f]{32}$`)

// errServerCheckNotAvailable: after a failure at the start nothing of the other gateways is read or stored.
var errServerCheckNotAvailable = errors.New("hosts: the server check is not available")

func (m *HostInventory) storedPeers(ctx context.Context) ([]storedPeer, error) {
	rows, err := m.db.QueryContext(ctx, "SELECT node_id, hostname, digest, updated_ms FROM host_peers ORDER BY hostname, node_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedPeer
	for rows.Next() {
		var p storedPeer
		if err := rows.Scan(&p.NodeID, &p.Hostname, &p.Digest, &p.UpdatedMS); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// LocalReportRaw returns the newest local gateway report with its SHA-256 digest.
func (m *HostInventory) LocalReportRaw(ctx context.Context) (servercheck.HostReportInfo, []byte, bool, error) {
	if !m.Available() {
		return servercheck.HostReportInfo{}, nil, false, nil
	}
	m.importLocalReportsIfStale(ctx)
	body, err := m.newestReport(ctx, localHostID)
	if err != nil || len(body) == 0 {
		return servercheck.HostReportInfo{}, nil, false, err
	}
	var meta struct {
		ReportID string `json:"report_id"`
		Host     struct {
			Hostname string `json:"hostname"`
		} `json:"host"`
		Run struct {
			StartedAt string `json:"started_at"`
		} `json:"run"`
	}
	if err := json.Unmarshal(body, &meta); err != nil || meta.ReportID == "" {
		return servercheck.HostReportInfo{}, nil, false, err
	}
	sum := sha256.Sum256(body)
	host := meta.Host.Hostname
	if host == "" {
		host = m.localHostname()
	}
	return servercheck.HostReportInfo{
		Digest:    hex.EncodeToString(sum[:]),
		ReportID:  meta.ReportID,
		StartedAt: meta.Run.StartedAt,
		Hostname:  host,
	}, body, true, nil
}

// PeerDigest returns the SHA-256 digest of the newest stored report of a peer
// gateway, or "" when none is stored.
func (m *HostInventory) PeerDigest(ctx context.Context, nodeID string) (string, error) {
	if !m.Available() {
		return "", errServerCheckNotAvailable
	}
	var d string
	err := m.db.QueryRowContext(ctx, "SELECT digest FROM host_peers WHERE node_id = ?", nodeID).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return d, err
}

// UpsertPeerReport validates and stores a server-check report from another
// gateway of the cluster under host_id = nodeID.
func (m *HostInventory) UpsertPeerReport(ctx context.Context, nodeID, hostname, expectedDigest string, raw []byte) error {
	if !m.Available() {
		return errServerCheckNotAvailable
	}
	if !peerNodeIDRe.MatchString(nodeID) {
		return fmt.Errorf("hosts: invalid peer node id %q", nodeID)
	}
	if len(raw) == 0 || len(raw) > contract.MaxHostReportBytes {
		return fmt.Errorf("hosts: peer report size %d out of range", len(raw))
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if expectedDigest != "" && digest != expectedDigest {
		return fmt.Errorf("hosts: peer report digest mismatch")
	}
	r, err := host_check.ParseReport(raw)
	if err != nil {
		return err
	}
	if r.Host.Role != "gateway" {
		return fmt.Errorf("hosts: peer report role %q is not gateway", r.Host.Role)
	}
	if hostname == "" {
		hostname = r.Host.Hostname
	}
	if hostname == "" {
		hostname = nodeID
	}
	now := m.now()
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := m.insertReportTx(ctx, tx, nodeID, r, raw, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_peers(node_id, hostname, digest, updated_ms) VALUES(?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET hostname = excluded.hostname, digest = excluded.digest, updated_ms = excluded.updated_ms`,
		nodeID, hostname, digest, toMillis(now)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return m.dropOldReports(ctx, nodeID, m.settings.KeepReports)
}

// RemovePeer drops a removed cluster member's stored peer report and acceptances.
func (m *HostInventory) RemovePeer(ctx context.Context, nodeID string) error {
	if !m.Available() {
		return errServerCheckNotAvailable
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		"DELETE FROM host_peers WHERE node_id = ?",
		"DELETE FROM host_reports WHERE host_id = ?",
		"DELETE FROM host_accepted WHERE host_id = ?",
		"DELETE FROM host_rejects WHERE host_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, q, nodeID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SharedValues are the accepted findings of all gateways. They lie in the table
// host_accepted, so the group reads them here.
func (s *ServerCheckService) SharedValues() []cluster.SharedValue {
	self := func() string {
		if s.group == nil {
			return "" // there is nothing to share
		}
		if records := s.group.Records(); records != nil {
			return records.ID()
		}
		return "" // the group has not started
	}
	return []cluster.SharedValue{{Key: "host_accepted", Depth: 1,
		Read: func(ctx context.Context) ([]byte, error) { return s.DumpClusterAccepted(ctx, self()) },
		Take: func(ctx context.Context, old, value []byte) error {
			return s.SwapClusterAccepted(ctx, self(), old, value)
		}}}
}

// DumpClusterAccepted returns all accepted findings for cluster gateways (local
// mapped to selfNodeID, plus peer gateways) as canonical JSON for cluster sync.
func (m *HostInventory) DumpClusterAccepted(ctx context.Context, selfNodeID string) ([]byte, error) {
	if !peerNodeIDRe.MatchString(selfNodeID) {
		return nil, nil
	}
	return dumpClusterAccepted(ctx, m.db, selfNodeID)
}

// SwapClusterAccepted replaces the cluster gateway rows in host_accepted when
// the current state still equals old, returning store.ErrChanged otherwise.
func (m *HostInventory) SwapClusterAccepted(ctx context.Context, selfNodeID string, old, v []byte) error {
	if !peerNodeIDRe.MatchString(selfNodeID) {
		return nil
	}
	var want map[string]groupAcceptance
	if len(v) > 0 {
		if err := json.Unmarshal(v, &want); err != nil {
			return err
		}
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cur, err := dumpClusterAccepted(ctx, tx, selfNodeID)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, old) {
		return store.ErrChanged
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM host_accepted WHERE host_id = ? OR host_id LIKE 'n-%'", localHostID); err != nil {
		return err
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	perHost := map[string]int{}
	for _, k := range keys {
		nodeID, fid, subj, ok := parseGroupAcceptanceKey(k)
		if !ok {
			continue
		}
		hostID := nodeID
		if nodeID == selfNodeID {
			hostID = localHostID
		}
		if perHost[hostID] >= maxAcceptedPerHost {
			continue
		}
		perHost[hostID]++
		a := want[k]
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_accepted(host_id, finding_id, subject, severity, note, accepted_ms) VALUES(?, ?, ?, ?, ?, ?)`,
			hostID, fid, subj, a.Severity, a.Note, a.AcceptedMS); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func dumpClusterAccepted(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, selfNodeID string) ([]byte, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, finding_id, subject, severity, note, accepted_ms
		FROM host_accepted WHERE host_id = ? OR host_id LIKE 'n-%'
		ORDER BY host_id, finding_id, subject`, localHostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]groupAcceptance{}
	for rows.Next() {
		var hostID, fid, subj, sev, note string
		var at int64
		if err := rows.Scan(&hostID, &fid, &subj, &sev, &note, &at); err != nil {
			return nil, err
		}
		nodeID := hostID
		if hostID == localHostID {
			nodeID = selfNodeID
		}
		if !peerNodeIDRe.MatchString(nodeID) {
			continue
		}
		m[groupAcceptanceKey(nodeID, fid, subj)] = groupAcceptance{Severity: sev, Note: note, AcceptedMS: at}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, nil
	}
	return json.Marshal(m)
}

func groupAcceptanceKey(nodeID, findingID, subject string) string {
	return nodeID + "|" + findingID + "|" + subject
}

func parseGroupAcceptanceKey(k string) (nodeID, findingID, subject string, ok bool) {
	p1 := strings.IndexByte(k, '|')
	if p1 <= 0 {
		return "", "", "", false
	}
	rest := k[p1+1:]
	p2 := strings.IndexByte(rest, '|')
	if p2 <= 0 {
		return "", "", "", false
	}
	nodeID = k[:p1]
	findingID = rest[:p2]
	subject = rest[p2+1:]
	if !peerNodeIDRe.MatchString(nodeID) {
		return "", "", "", false
	}
	return nodeID, findingID, subject, true
}

package servercheck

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
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostcheck"
)

// Peer gateway reports and cluster-wide accepted findings (FEAT-15, FEAT-16).
// Each gateway in a cluster keeps the newest local host-check report of every
// other gateway under host_id = <member node id> (role: gateway). Reports pass
// the same size, schema and forbidden-content checks as local reports.

var peerNodeIDRe = regexp.MustCompile(`^n-[0-9a-f]{32}$`)

var _ modules.HostReports = (*Gateway)(nil)

// errOff: without host_check nothing of the other gateways is read or stored.
var errOff = errors.New("hosts: host_check is not set")

type peerRow struct {
	NodeID, Hostname, Digest string
	UpdatedMS                int64
}

func (g *Gateway) peers(ctx context.Context) ([]peerRow, error) {
	rows, err := g.db.QueryContext(ctx, "SELECT node_id, hostname, digest, updated_ms FROM host_peers ORDER BY hostname, node_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []peerRow
	for rows.Next() {
		var p peerRow
		if err := rows.Scan(&p.NodeID, &p.Hostname, &p.Digest, &p.UpdatedMS); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// LocalReportRaw returns the newest local gateway report with its SHA-256 digest.
func (g *Gateway) LocalReportRaw(ctx context.Context) (modules.HostReportInfo, []byte, bool, error) {
	if !g.Enabled() {
		return modules.HostReportInfo{}, nil, false, nil
	}
	g.scanIfStale(ctx)
	body, err := g.newestBody(ctx, LocalID)
	if err != nil || len(body) == 0 {
		return modules.HostReportInfo{}, nil, false, err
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
		return modules.HostReportInfo{}, nil, false, err
	}
	sum := sha256.Sum256(body)
	host := meta.Host.Hostname
	if host == "" {
		host = g.localHostname()
	}
	return modules.HostReportInfo{
		Digest:    hex.EncodeToString(sum[:]),
		ReportID:  meta.ReportID,
		StartedAt: meta.Run.StartedAt,
		Hostname:  host,
	}, body, true, nil
}

// PeerDigest returns the SHA-256 digest of the newest stored report of a peer
// gateway, or "" when none is stored.
func (g *Gateway) PeerDigest(ctx context.Context, nodeID string) (string, error) {
	if !g.Enabled() {
		return "", errOff
	}
	var d string
	err := g.db.QueryRowContext(ctx, "SELECT digest FROM host_peers WHERE node_id = ?", nodeID).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return d, err
}

// UpsertPeerReport validates and stores a server-check report from another
// gateway of the cluster under host_id = nodeID.
func (g *Gateway) UpsertPeerReport(ctx context.Context, nodeID, hostname, expectedDigest string, raw []byte) error {
	if !g.Enabled() {
		return errOff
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
	r, err := hostcheck.ParseReport(raw)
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
	now := g.now()
	tx, err := g.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := g.insertReportTx(ctx, tx, nodeID, r, raw, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_peers(node_id, hostname, digest, updated_ms) VALUES(?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET hostname = excluded.hostname, digest = excluded.digest, updated_ms = excluded.updated_ms`,
		nodeID, hostname, digest, ms(now)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return g.prune(ctx, nodeID, g.keep())
}

// RemovePeer drops a removed cluster member's stored peer report and acceptances.
func (g *Gateway) RemovePeer(ctx context.Context, nodeID string) error {
	if !g.Enabled() {
		return errOff
	}
	tx, err := g.db.BeginTx(ctx, nil)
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

// ------------------------------------------------ cluster sync of host_accepted

type syncedAccept struct {
	Severity   string `json:"severity"`
	Note       string `json:"note,omitempty"`
	AcceptedMS int64  `json:"accepted_ms"`
}

func acceptEntryKey(nodeID, findingID, subject string) string {
	return nodeID + "|" + findingID + "|" + subject
}

func parseAcceptEntryKey(k string) (nodeID, findingID, subject string, ok bool) {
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

func dumpClusterAcceptedTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, selfNodeID string) ([]byte, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, finding_id, subject, severity, note, accepted_ms
		FROM host_accepted WHERE host_id = ? OR host_id LIKE 'n-%'
		ORDER BY host_id, finding_id, subject`, LocalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]syncedAccept{}
	for rows.Next() {
		var hostID, fid, subj, sev, note string
		var at int64
		if err := rows.Scan(&hostID, &fid, &subj, &sev, &note, &at); err != nil {
			return nil, err
		}
		nodeID := hostID
		if hostID == LocalID {
			nodeID = selfNodeID
		}
		if !peerNodeIDRe.MatchString(nodeID) {
			continue
		}
		m[acceptEntryKey(nodeID, fid, subj)] = syncedAccept{Severity: sev, Note: note, AcceptedMS: at}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, nil
	}
	return json.Marshal(m)
}

// DumpClusterAccepted returns all accepted findings for cluster gateways (local
// mapped to selfNodeID, plus peer gateways) as canonical JSON for cluster sync.
func (g *Gateway) DumpClusterAccepted(ctx context.Context, selfNodeID string) ([]byte, error) {
	if !peerNodeIDRe.MatchString(selfNodeID) {
		return nil, nil
	}
	return dumpClusterAcceptedTx(ctx, g.db, selfNodeID)
}

// SwapClusterAccepted replaces the cluster gateway rows in host_accepted when
// the current state still equals old, returning store.ErrChanged otherwise.
func (g *Gateway) SwapClusterAccepted(ctx context.Context, selfNodeID string, old, v []byte) error {
	if !peerNodeIDRe.MatchString(selfNodeID) {
		return nil
	}
	var want map[string]syncedAccept
	if len(v) > 0 {
		if err := json.Unmarshal(v, &want); err != nil {
			return err
		}
	}
	tx, err := g.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cur, err := dumpClusterAcceptedTx(ctx, tx, selfNodeID)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, old) {
		return store.ErrChanged
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM host_accepted WHERE host_id = ? OR host_id LIKE 'n-%'", LocalID); err != nil {
		return err
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	perHost := map[string]int{}
	for _, k := range keys {
		nodeID, fid, subj, ok := parseAcceptEntryKey(k)
		if !ok {
			continue
		}
		hostID := nodeID
		if nodeID == selfNodeID {
			hostID = LocalID
		}
		if perHost[hostID] >= MaxAccepted {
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

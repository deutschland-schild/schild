package internal

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/config"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/checked_hosts"
)

var agentIDClean = regexp.MustCompile(`[^a-z0-9-]+`)

// newAgentID derives a free agent id from a hostname (never "local").
func (m *HostInventory) newAgentID(ctx context.Context, tx *sql.Tx, hostname string) (string, error) {
	base := agentIDClean.ReplaceAllString(strings.SplitN(strings.ToLower(hostname), ".", 2)[0], "-")
	base = strings.Trim(base, "-")
	if base == "" || base == localHostID {
		base = "agent"
	}
	if len(base) > 56 {
		base = base[:56]
	}
	for i := 1; i < 10000; i++ {
		id := base
		if i > 1 {
			id = fmt.Sprintf("%s-%d", base, i)
		}
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM host_agents WHERE id = ?", id).Scan(&n); err != nil {
			return "", err
		}
		if n == 0 {
			return id, nil
		}
	}
	return "", errors.New("hosts: no free agent id")
}

func fingerprintOf(publicKey string) (string, error) {
	pub, err := keys.ParsePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// takeOverAgentsOfConfig mirrors AgentsConfig.Keys into host_agents (source config):
// new keys are enrolled, revoked: true revokes, removed keys are dropped (their reports
// stay until retention).
func (m *HostInventory) takeOverAgentsOfConfig(ctx context.Context) error {
	want := map[string]config.AgentKey{}
	if m.Available() {
		if err := m.settings.CheckTrust(); err != nil {
			return err
		}
		for _, k := range m.settings.Agents.Keys {
			want[k.KeyID] = k
		}
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT id, keyid, status FROM host_agents WHERE source = 'config'")
	if err != nil {
		return err
	}
	have := map[string][2]string{}
	for rows.Next() {
		var id, keyid, status string
		if err := rows.Scan(&id, &keyid, &status); err != nil {
			rows.Close()
			return err
		}
		have[keyid] = [2]string{id, status}
	}
	rows.Close()
	now := toMillis(m.now())
	for keyid, h := range have {
		if _, ok := want[keyid]; !ok {
			if _, err := tx.ExecContext(ctx, "DELETE FROM host_agents WHERE id = ?", h[0]); err != nil {
				return err
			}
		}
	}
	for keyid, k := range want {
		status := "enrolled"
		if k.Revoked {
			status = "revoked"
		}
		if h, ok := have[keyid]; ok {
			if h[1] != status {
				rv := int64(0)
				if status == "revoked" {
					rv = now
				}
				if _, err := tx.ExecContext(ctx, "UPDATE host_agents SET status = ?, revoked_ms = ? WHERE id = ?", status, rv, h[0]); err != nil {
					return err
				}
			}
			continue
		}
		fp, err := fingerprintOf(k.PublicKey)
		if err != nil {
			return err
		}
		host := k.Hostname
		if host == "" {
			host = strings.SplitN(keyid, "/", 2)[0]
		}
		// A key enrolled by code before it moved into the config.
		if _, err := tx.ExecContext(ctx, "DELETE FROM host_agents WHERE (keyid = ? OR public_key = ?) AND source = 'code'", keyid, k.PublicKey); err != nil {
			return err
		}
		id, err := m.newAgentID(ctx, tx, host)
		if err != nil {
			return err
		}
		rv := int64(0)
		if k.Revoked {
			rv = now
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO host_agents("+agentColumns+") VALUES(?, ?, '', ?, ?, ?, ?, 'config', ?, ?, ?, '')",
			id, host, keyid, k.PublicKey, fp, status, now, now, rv); err != nil {
			return fmt.Errorf("hosts: agent %s from the config: %w", keyid, err)
		}
	}
	return tx.Commit()
}

// trust returns the trust store of agent keys (enrolled and revoked; a
// revoked key must verify to be answered with "revoked") and the revoked
// set. Pending agents are not trusted.
func (m *HostInventory) agentTrust(ctx context.Context) (*keys.TrustStore, map[string]bool, error) {
	ts := keys.NewTrustStore()
	revoked := map[string]bool{}
	as, err := m.storedAgents(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, a := range as {
		if a.Status == "pending" {
			continue
		}
		pub, err := keys.ParsePublicKey(a.PublicKey)
		if err != nil {
			continue
		}
		if err := ts.Add(keys.TrustedKey{KeyID: a.KeyID, Public: pub, Purposes: []contract.Purpose{contract.PurposeAgent}}); err != nil {
			continue
		}
		if a.Status == "revoked" {
			revoked[a.KeyID] = true
		}
	}
	return ts, revoked, nil
}

// ConfirmAgent enrols a pending agent after the admin compared fingerprints. Its
// reports count from then on. label "" keeps the one of the enrolment. It returns ErrNotFound,
// ErrAgentChanged or ErrFingerprintMismatch.
func (m *HostInventory) ConfirmAgent(ctx context.Context, id, fingerprint, label string) (*checked_hosts.Agent, error) {
	a, err := m.storedAgentBy(ctx, "id", id)
	if err != nil {
		return nil, err
	}
	if a.Status != "pending" {
		return nil, checked_hosts.ErrAgentChanged
	}
	if !strings.EqualFold(strings.TrimSpace(fingerprint), a.Fingerprint) {
		return nil, checked_hosts.ErrFingerprintMismatch
	}
	if label == "" {
		label = a.Label
	}
	res, err := m.db.ExecContext(ctx, "UPDATE host_agents SET status = 'enrolled', confirmed_ms = ?, label = ? WHERE id = ? AND status = 'pending'", toMillis(m.now()), label, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, checked_hosts.ErrAgentChanged
	}
	m.log.Info("agent confirmed", "agent", id, "keyid", a.KeyID)
	return m.agentByID(ctx, id)
}

// RevokeAgent puts an agent's key on the revocation list (also rejects a pending
// one). Agents from the config are revoked there. It returns ErrNotFound, ErrAgentChanged or
// ErrAgentOfConfig.
func (m *HostInventory) RevokeAgent(ctx context.Context, id, note string) (*checked_hosts.Agent, error) {
	a, err := m.storedAgentBy(ctx, "id", id)
	if err != nil {
		return nil, err
	}
	if a.Source == "config" {
		return nil, checked_hosts.ErrAgentOfConfig
	}
	if a.Status == "revoked" {
		return nil, checked_hosts.ErrAgentChanged
	}
	if _, err := m.db.ExecContext(ctx, "UPDATE host_agents SET status = 'revoked', revoked_ms = ?, note = ? WHERE id = ?", toMillis(m.now()), note, id); err != nil {
		return nil, err
	}
	m.log.Info("agent revoked", "agent", id, "keyid", a.KeyID)
	return m.agentByID(ctx, id)
}

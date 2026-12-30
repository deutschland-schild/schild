package internal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/verify"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/checked_hosts"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// codeAlphabet is the contract's code alphabet (no I, O, 0, 1).
const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// dnsNameRe is a host name as the enrolment command may carry it.
var dnsNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)

// NewEnrolment stores a new one-time code (only its hash) and returns the command for the
// app VM. requestHost is the dashboard's Host header, used for the gateway URL unless
// SCHILD_AGENT_URL is set. The code cannot be read again. ttlMinutes 0 takes the time of the
// settings. Without agents in the settings it returns ErrAgentsDisabled.
func (m *HostInventory) NewEnrolment(ctx context.Context, label string, ttlMinutes int, requestHost string) (*checked_hosts.Enrolment, error) {
	if !m.agentsEnabled() {
		return nil, checked_hosts.ErrAgentsDisabled
	}
	if ttlMinutes <= 0 {
		ttlMinutes = duration_settings.In(m.settings.Agents.EnrolmentCodeLifetime, time.Minute)
	}
	if ttlMinutes <= 0 {
		ttlMinutes = 30
	}
	code := newEnrolmentCode()
	now := m.now()
	exp := now.Add(time.Duration(ttlMinutes) * time.Minute)
	if _, err := m.db.ExecContext(ctx, "DELETE FROM host_enrolments WHERE used_ms = 0 AND expires_ms < ?", toMillis(now.Add(-24*time.Hour))); err != nil {
		return nil, err
	}
	if _, err := m.db.ExecContext(ctx, "INSERT INTO host_enrolments(code_hash, label, created_ms, expires_ms) VALUES(?, ?, ?, ?)", codeHash(code), label, toMillis(now), toMillis(exp)); err != nil {
		return nil, err
	}
	u := m.agentURL(requestHost)
	return &checked_hosts.Enrolment{Code: code, Label: label, ExpiresAt: exp, GatewayURL: u, GatewayName: m.nodeName, GatewayPin: m.certificatePin,
		Command: "sudo schild-agent enrol --gateway " + u + " --gateway-name " + m.nodeName + " --pin " + m.certificatePin + " --code " + code}, nil
}

// newEnrolmentCode returns a one-time code XXXX-XXXX-XXXX-XXXX (80 bits).
func newEnrolmentCode() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	out := make([]byte, 0, 19)
	for i, c := range b {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, codeAlphabet[int(c)%len(codeAlphabet)]) // 256 % 32 == 0: no bias
	}
	return string(out)
}

func codeHash(code string) string {
	h := sha256.Sum256([]byte("schild/agent-enrolment/v0\x00" + strings.ToUpper(code)))
	return hex.EncodeToString(h[:])
}

func (m *HostInventory) agentURL(requestHost string) string {
	if m.agentURLOverride != "" {
		return strings.TrimSuffix(m.agentURLOverride, "/")
	}
	if v := os.Getenv("SCHILD_AGENT_URL"); v != "" {
		return strings.TrimSuffix(v, "/")
	}
	port := "8790"
	host := ""
	if lh, lp, err := net.SplitHostPort(m.settings.Agents.Listen); err == nil {
		port = lp
		if a, err := netip.ParseAddr(lh); err == nil && !a.IsUnspecified() && !a.IsLoopback() {
			host = lh
		}
	}
	if host == "" {
		h := requestHost
		if hh, _, err := net.SplitHostPort(requestHost); err == nil {
			h = hh
		}
		h = strings.Trim(h, "[]")
		a, err := netip.ParseAddr(h)
		// The URL goes into a command the operator runs with sudo, and Go
		// lets $ ( ) ; & through in a Host header: only an address or a
		// plain DNS name is taken from it.
		if h != "" && h != "localhost" && (err == nil && !a.IsLoopback() || err != nil && dnsNameRe.MatchString(h)) {
			host = h
		}
	}
	if host == "" {
		host = m.nodeName
	}
	return "https://" + net.JoinHostPort(host, port)
}

func (m *HostInventory) serveEnrol(w http.ResponseWriter, r *http.Request) {
	peer := peerKey(r)
	if !m.requestCounts.allow("enrol-fail:"+peer, m.now(), 0) || !m.requestCounts.allow("enrol:"+peer, m.now(), m.agentLimits.PeerRequests) {
		closeConnectionAfterAnswer(w)
		m.answer(w, "retry", "", "rate", 900)
		return
	}
	raw, done, res := m.readBody(w, r, contract.MaxEnrolmentBytes, m.sharedBodyBudget)
	switch res {
	case bodyNoLength:
		closeConnectionAfterAnswer(w)
		m.answerWithHTTPStatus(w, "rejected", "", string(contract.CodeMalformed), 0, http.StatusLengthRequired)
		return
	case bodyOversize:
		closeConnectionAfterAnswer(w)
		m.answer(w, "rejected", "", string(contract.CodeOversize), 0)
		return
	case bodyBusy:
		m.requestCounts.refund("enrol:" + peer)
		closeConnectionAfterAnswer(w)
		m.answer(w, "retry", "", "", 30)
		return
	case bodyBroken:
		closeConnectionAfterAnswer(w)
		m.answer(w, "rejected", "", string(contract.CodeMalformed), 0)
		return
	}
	defer done()
	nonce, _, _ := unverifiedNonce(raw)
	if !m.takeVerifySlot() {
		m.requestCounts.refund("enrol:" + peer)
		m.answer(w, "retry", nonce, "", 30)
		return
	}
	defer m.giveVerifySlotBack()
	status, code, detail := m.verifyAndStoreEnrolment(r.Context(), raw)
	if status == "rejected" {
		m.requestCounts.fail("enrol-fail:"+peer, m.now())
		ratelog.Warn(m.log, "agent enrolment rejected", "code", code, "detail", detail, "peer", peer)
	}
	m.answer(w, status, nonce, code, 30)
}

// verifyAndStoreEnrolment consumes the one-time code and stores the agent as pending.
func (m *HostInventory) verifyAndStoreEnrolment(ctx context.Context, raw []byte) (status, code, detail string) {
	if !m.agentsEnabled() {
		return "rejected", "enrolment_code", "agents are not enabled on this gateway"
	}
	vctx := &verify.Context{Now: m.now(), Gateway: m.nodeName, Seen: func(n string) bool {
		_, ok := m.nonceDigest(ctx, n)
		return ok
	}}
	res, err := verify.AgentEnrolment(raw, vctx)
	if err != nil {
		c := string(contract.CodeOf(err))
		if c == "" {
			c = string(contract.CodeMalformed)
		}
		return "rejected", c, contract.SafeDetail(err)
	}
	e := res.Enrolment
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return "retry", "", ""
	}
	defer tx.Rollback()
	// A key id or public key already known: rejected, the code is not
	// consumed.
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM host_agents WHERE keyid = ? OR public_key = ?", e.KeyID, e.PublicKey).Scan(&n); err != nil {
		return "retry", "", ""
	}
	if n > 0 {
		return "rejected", "enrolment_code", "key id or public key already known"
	}
	h := codeHash(e.Code)
	var label string
	var expires, used int64
	err = tx.QueryRowContext(ctx, "SELECT label, expires_ms, used_ms FROM host_enrolments WHERE code_hash = ?", h).Scan(&label, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (used != 0 || fromMillis(expires).Before(m.now()))) {
		return "rejected", "enrolment_code", "unknown, used or expired code"
	}
	if err != nil {
		return "retry", "", ""
	}
	id, err := m.newAgentID(ctx, tx, e.Hostname)
	if err != nil {
		return "retry", "", ""
	}
	fp, _ := fingerprintOf(e.PublicKey)
	now := toMillis(m.now())
	if _, err := tx.ExecContext(ctx, "INSERT INTO host_agents("+agentColumns+") VALUES(?, ?, ?, ?, ?, ?, 'pending', 'code', ?, 0, 0, '')",
		id, e.Hostname, label, e.KeyID, e.PublicKey, fp, now); err != nil {
		return "rejected", "enrolment_code", "key already known"
	}
	if _, err := tx.ExecContext(ctx, "UPDATE host_enrolments SET used_ms = ?, agent_id = ? WHERE code_hash = ? AND used_ms = 0", now, id, h); err != nil {
		return "retry", "", ""
	}
	issued, _ := msg.ParseTime(e.IssuedAt)
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO agent_nonces(nonce, digest, expires_ms) VALUES(?, ?, ?)", e.Nonce, res.Digest, toMillis(issued.Add(verify.AgentMessageWindow))); err != nil {
		return "retry", "", ""
	}
	if err := tx.Commit(); err != nil {
		return "retry", "", ""
	}
	m.log.Info("agent enrolment received, waits for confirmation in the dashboard", "agent", id, "hostname", e.Hostname, "fingerprint", fp)
	return "pending", "", ""
}

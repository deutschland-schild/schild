package impl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract"
	hc "github.com/deutschland-schild/schild/contract/hostcheck"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/verify"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_check"
)

// reportLane is the request budget a report is charged to: the address's
// own, or the slice an enrolled agent's key header opens.
type reportLane struct {
	key    string
	keyMax int
	pool   *byteBudget
	// lane is the agent id the request runs on, empty when it runs on the
	// address budget.
	lane string
	// header is the raw key header, kept to tell a lane claim from the
	// signature that has to back it.
	header string
}

// reportOutcome is what verifyAndStoreReport learned about one report request: the status
// of the answer and, when rejected, the contract code and detail.
type reportOutcome struct {
	status, code, detail string
	signedByEnrolled     bool
}

// codes that come after the signature check in the verification order: the
// sender is known, so the rejection can be shown at its host.
var afterSignature = map[string]bool{string(contract.CodeRevoked): true, string(contract.CodeForbiddenField): true, string(contract.CodeForbiddenContent): true,
	string(contract.CodeSchema): true, string(contract.CodeClockSkew): true, string(contract.CodeExpired): true, string(contract.CodeChannel): true, string(contract.CodeReplay): true}

func (m *HostInventory) serveReport(w http.ResponseWriter, r *http.Request) {
	now := m.now()
	peer := peerKey(r)
	ctx := r.Context()
	ln := m.reportLaneOf(ctx, r, peer)
	if !m.requestCounts.allow(ln.key, now, ln.keyMax) {
		closeConnectionAfterAnswer(w)
		m.answer(w, "retry", "", "rate", 60)
		return
	}
	raw, done, res := m.readBody(w, r, contract.LimitsFor(contract.KindAgentReport).MaxEnvelopeBytes, ln.pool)
	if res != bodyOK {
		m.answerBodyFailure(w, ln, res)
		return
	}
	defer done()
	nonce, keyid, digest := unverifiedNonce(raw)
	if !m.takeVerifySlot() {
		m.answerBusy(w, ln, nonce)
		return
	}
	defer m.giveVerifySlotBack()
	out := m.ingestReport(ctx, raw)
	if out.code != "" && afterSignature[out.code] {
		if a, err := m.storedAgentBy(ctx, "keyid", keyid); err == nil {
			m.recordReject(ctx, a.ID, out.code, out.detail)
		}
	}
	m.chargeReport(ctx, ln, peer, keyid, out.status, now, out.signedByEnrolled)
	if out.code == string(contract.CodeReplay) && m.replayOfAckLost(ctx, nonce, digest) {
		m.answer(w, "duplicate", nonce, "", 0)
		return
	}
	if out.status == "rejected" {
		ratelog.Warn(m.log, "agent report rejected", "code", out.code, "detail", out.detail, "peer", peer)
	}
	m.answer(w, out.status, nonce, out.code, 30)
}

// reportLaneOf picks the budget of a report request. An enrolled agent names
// its key in a header: its own request budget and a reserved slice of the
// body budget, so a flood from other addresses does not keep it in retry.
// The header is only a hint; the signature decides, and a mismatch is
// charged to the address too.
func (m *HostInventory) reportLaneOf(ctx context.Context, r *http.Request, peer string) reportLane {
	res := reportLane{key: peer, keyMax: m.agentLimits.PeerRequests, pool: m.sharedBodyBudget}
	k := r.Header.Get(agentKeyHeader)
	if k == "" || len(k) > 128 {
		return res
	}
	a, err := m.storedAgentBy(ctx, "keyid", k)
	if err != nil || a.Status != "enrolled" {
		return res
	}
	res.lane, res.header = a.ID, k
	res.key, res.keyMax, res.pool = "agent:"+a.ID, m.agentLimits.AgentRequests, m.agentBodyBudget
	return res
}

// answerBodyFailure answers a report whose body could not be read, without
// verification. A busy gateway is its own state, not the sender's doing: the
// request is refunded and the sender is asked to try again.
func (m *HostInventory) answerBodyFailure(w http.ResponseWriter, ln reportLane, res bodyResult) {
	closeConnectionAfterAnswer(w)
	switch res {
	case bodyNoLength:
		m.answerWithHTTPStatus(w, "rejected", "", string(contract.CodeMalformed), 0, http.StatusLengthRequired)
	case bodyOversize:
		m.answer(w, "rejected", "", string(contract.CodeOversize), 0)
	case bodyBusy:
		m.requestCounts.refund(ln.key)
		m.answer(w, "retry", "", "", 30)
	default: // bodyBroken
		m.answer(w, "rejected", "", string(contract.CodeMalformed), 0)
	}
}

// answerBusy answers a report when the verification slots are all taken:
// nothing was verified, so the request is refunded and the sender is asked
// to try again.
func (m *HostInventory) answerBusy(w http.ResponseWriter, ln reportLane, nonce string) {
	m.requestCounts.refund(ln.key)
	m.answer(w, "retry", nonce, "", 30)
}

// chargeReport moves the charge of one request between the address budget
// and the agent budget, once the signature has shown who the sender is.
// signedByEnrolled is the signature's verdict on the sender, and the lane's
// own header claim is not enough to keep its budget.
func (m *HostInventory) chargeReport(ctx context.Context, ln reportLane, peer, keyid, status string, now time.Time, signedByEnrolled bool) {
	switch {
	case ln.lane != "" && (!signedByEnrolled || keyid != ln.header):
		// A lane claim the signature does not back: the address pays too.
		m.requestCounts.allow(peer, now, m.agentLimits.PeerRequests)
	case ln.lane == "" && signedByEnrolled && status != "retry":
		// An enrolled agent without the header (older agent): its request
		// moves from the address budget to the agent's.
		// Once the agent's own budget is used up, the address keeps the
		// charge (no way around both budgets by leaving the header out).
		if a, err := m.storedAgentBy(ctx, "keyid", keyid); err == nil && m.requestCounts.allow("agent:"+a.ID, now, m.agentLimits.AgentRequests) {
			m.requestCounts.refund(peer)
		}
	}
	if status == "retry" {
		m.requestCounts.refund(ln.key)
	}
}

// replayOfAckLost reports whether a rejected replay is the same message
// again (an ack lost): a duplicate, not an attack.
func (m *HostInventory) replayOfAckLost(ctx context.Context, nonce, digest string) bool {
	d, ok := m.nonceDigest(ctx, nonce)
	return ok && d == digest
}

// ingestReport adds to verifyAndStoreReport what the signature says about the sender.
func (m *HostInventory) ingestReport(ctx context.Context, raw []byte) reportOutcome {
	status, code, detail := m.verifyAndStoreReport(ctx, raw)
	return reportOutcome{status: status, code: code, detail: detail,
		signedByEnrolled: status == "accepted" || status == "duplicate" || (code != "" && afterSignature[code])}
}

// verifyAndStoreReport takes one envelope of an agent. It returns the status of the answer
// and, when rejected, the contract code.
func (m *HostInventory) verifyAndStoreReport(ctx context.Context, raw []byte) (status, code, detail string) {
	if !m.agentsEnabled() {
		return "rejected", string(contract.CodeSignature), "agents are not enabled on this gateway"
	}
	ts, revoked, err := m.agentTrust(ctx)
	if err != nil {
		ratelog.Error(m.log, "agent trust store", "err", err)
		return "retry", "", ""
	}
	vctx := &verify.Context{Now: m.now(), Trust: ts, Gateway: m.site.NodeName,
		Revoked: func(k string) bool { return revoked[k] },
		Seen: func(n string) bool {
			_, ok := m.nonceDigest(ctx, n)
			return ok
		}}
	res, err := verify.Signed(contract.KindAgentReport, raw, vctx)
	if err != nil {
		c := string(contract.CodeOf(err))
		if c == "" {
			c = string(contract.CodeMalformed)
		}
		// Value-free: code and JSON pointer only (contract errors quote
		// the offending value; it must not reach the dashboard or logs).
		return "rejected", c, contract.SafeDetail(err)
	}
	ar := res.Value.(*hc.AgentReport)
	a, err := m.storedAgentBy(ctx, "keyid", res.Signers[0].KeyID)
	if err != nil || a.Status != "enrolled" {
		return "rejected", string(contract.CodeSignature), "agent not enrolled"
	}
	// The report exactly as signed.
	var p struct {
		Report json.RawMessage `json:"report"`
	}
	if err := json.Unmarshal(res.Payload, &p); err != nil {
		return "rejected", string(contract.CodeMalformed), string(contract.CodeMalformed)
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, p.Report); err != nil {
		return "rejected", string(contract.CodeMalformed), string(contract.CodeMalformed)
	}
	issued, _ := msg.ParseTime(ar.IssuedAt)
	sum := sha256.Sum256(res.Payload)
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return "retry", "", ""
	}
	defer tx.Rollback()
	exp := issued.Add(verify.AgentMessageWindow)
	if exp.Before(m.now().Add(verify.AgentMessageWindow)) {
		exp = m.now().Add(verify.AgentMessageWindow)
	}
	resIns, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO agent_nonces(nonce, digest, expires_ms) VALUES(?, ?, ?)", ar.Nonce, hex.EncodeToString(sum[:]), toMillis(exp))
	if err != nil {
		return "retry", "", ""
	}
	if n, _ := resIns.RowsAffected(); n == 0 {
		return "rejected", string(contract.CodeReplay), string(contract.CodeReplay) + " at /nonce"
	}
	if err := m.insertReportTx(ctx, tx, a.ID, &ar.Report, buf.Bytes(), m.now()); err != nil {
		ratelog.Error(m.log, "store agent report", "err", err)
		return "retry", "", ""
	}
	if err := tx.Commit(); err != nil {
		return "retry", "", ""
	}
	if err := m.dropOldReports(ctx, a.ID, m.settings.KeepReports); err != nil {
		ratelog.Warn(m.log, "prune host reports", "err", err)
	}
	m.log.Info("agent report accepted", "agent", a.ID, "findings", len(ar.Report.Findings))
	return "accepted", "", ""
}

func (m *HostInventory) insertReport(ctx context.Context, hostID string, r *hc.Report, body []byte, received time.Time) error {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := m.insertReportTx(ctx, tx, hostID, r, body, received); err != nil {
		return err
	}
	return tx.Commit()
}

// insertReportTx stores a report; the same report_id twice (a retry after a
// lost ack, re-signed with a new nonce) is stored once.
func (m *HostInventory) insertReportTx(ctx context.Context, tx *sql.Tx, hostID string, r *hc.Report, body []byte, received time.Time) error {
	c := host_check.Count(r)
	started, err := msg.ParseTime(r.Run.StartedAt)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_reports(host_id, report_id, started_ms, received_ms, critical, high, medium, low, info, unreadable, body)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, hostID, r.ReportID, toMillis(started), toMillis(received), c.Critical, c.High, c.Medium, c.Low, c.Info, c.Unreadable, body)
	return err
}

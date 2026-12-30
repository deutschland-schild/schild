package internal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/dsse"
	hc "github.com/deutschland-schild/schild/contract/hostcheck"
	"github.com/deutschland-schild/schild/contract/msg"
)

// AgentListenerLimits bound what the listener can cost (host-check.md section 6), whatever
// the number of senders:
//
//   - connections: at most MaxConns open at once and MaxConnsPerPeer per
//     address (IPv6: per /64); excess connections from one peer are closed
//     at accept, before the TLS handshake; at the global cap the oldest
//     connection still waiting for its request headers makes room for the
//     new one (see cappedListener);
//   - time: TLS handshake and headers within HeaderTimeout, the body at
//     MinBodyRate or faster, idle keep-alive connections closed after
//     IdleTimeout;
//   - memory: a body is read only when its Content-Length is declared, not
//     above the endpoint's limit, and fits into the in-flight body budget
//     (BodyBudget shared by everyone, LaneBudget reserved for enrolled
//     agents); otherwise the answer comes before a single body byte is read;
//   - CPU: at most VerifyConcurrency verifications at once.
//
// Worst case with the defaults: 512 connections x ~70 KiB TLS/HTTP state +
// 6 MiB bodies + 4 verifications of a 768 KiB envelope (~30 MiB) stays far
// below 100 MiB.
type AgentListenerLimits struct {
	MaxConns          int
	MaxConnsPerPeer   int
	HeaderTimeout     time.Duration
	IdleTimeout       time.Duration
	MinBodyRate       int64 // bytes per second
	BodyBudget        int64
	LaneBudget        int64
	VerifyConcurrency int
	PeerRequests      int // per 15 minutes and address (prefix)
	AgentRequests     int // per 15 minutes and enrolled agent
}

// DefaultLimits are the limits of a gateway.
var DefaultLimits = AgentListenerLimits{
	MaxConns:          512,
	MaxConnsPerPeer:   8,
	HeaderTimeout:     5 * time.Second,
	IdleTimeout:       30 * time.Second,
	MinBodyRate:       64 << 10,
	BodyBudget:        4 << 20,
	LaneBudget:        2 << 20,
	VerifyConcurrency: 4,
	PeerRequests:      120,
	AgentRequests:     120,
}

type bodyResult int

const (
	bodyOK bodyResult = iota
	bodyNoLength
	bodyOversize
	bodyBusy
	bodyBroken
)

// agentKeyHeader carries an agent's key id with each report (lane hint).
const agentKeyHeader = "Schild-Agent-Key"

// zeroNonce answers requests whose nonce cannot be read.
var zeroNonce = strings.Repeat("0", 32)

// errNoListenAddress: there is no default address. The operator picks the (private)
// interface explicitly.
var errNoListenAddress = errors.New("server_check.agents.listen is not set; the agent listener does not start without an explicit address (bind it to the interface the app VMs reach, firewall it from everything else)")

// NewAgentServer returns the TLS server of the agent listener, or errNoListenAddress.
func (m *HostInventory) NewAgentServer() (*http.Server, error) {
	listen := m.settings.Agents.Listen
	if !m.Available() || listen == "" {
		return nil, errNoListenAddress
	}
	l := m.agentLimits
	return &http.Server{Addr: listen, Handler: m.AgentHandler(),
		// Headers (and the TLS handshake, which uses the smallest of these
		// timeouts) within HeaderTimeout; the body deadline is set per
		// request from its length and MinBodyRate.
		ReadHeaderTimeout: l.HeaderTimeout, ReadTimeout: 0, WriteTimeout: 30 * time.Second, IdleTimeout: l.IdleTimeout,
		MaxHeaderBytes: 8 << 10, TLSConfig: agentTLSConfig(m.certificate), ConnState: trackConnState,
		ErrorLog: debugLogger(m.log)}, nil
}

// AgentHandler serves the agent listener: POST /v0/agent/report,
// POST /v0/agent/enrol, GET /healthz. Nothing else; the answer is always an
// ack, never an instruction.
func (m *HostInventory) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v0/agent/report", m.serveReport)
	mux.HandleFunc("POST /v0/agent/enrol", m.serveEnrol)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "not found", http.StatusNotFound) })
	return mux
}

// answer writes the ack. HTTP status per host-check.md section 6.
func (m *HostInventory) answer(w http.ResponseWriter, status, nonce, code string, retry int) {
	m.answerWithHTTPStatus(w, status, nonce, code, retry, 0)
}

// answerWithHTTPStatus is answer with an explicit HTTP status (411 for a missing
// Content-Length); httpStatus 0 maps as usual.
func (m *HostInventory) answerWithHTTPStatus(w http.ResponseWriter, status, nonce, code string, retry, httpStatus int) {
	a := hc.Ack{Schema: hc.SchemaAck, Status: status, Nonce: nonce, ReceivedAt: msg.FormatTime(m.now())}
	if !isNonce(nonce) {
		a.Nonce = zeroNonce
	}
	if status == "rejected" {
		a.Error = &code
	}
	http := 200
	switch status {
	case "retry":
		a.RetryAfterS = retry
		http = 503
		if code == "rate" {
			http = 429
		}
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	case "rejected":
		switch code {
		case string(contract.CodeOversize):
			http = 413
		case string(contract.CodeSignature):
			http = 401
		case string(contract.CodeRevoked), string(contract.CodeTestKey):
			http = 403
		case string(contract.CodeReplay), "enrolment_code":
			http = 409
		default:
			http = 400
		}
	}
	if httpStatus != 0 {
		http = httpStatus
	}
	b, _ := json.Marshal(a)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http)
	_, _ = w.Write(b)
}

func isNonce(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// unverifiedNonce reads the nonce from an envelope nobody has checked (only to address
// the ack; nothing is trusted from it).
func unverifiedNonce(raw []byte) (nonce, keyid, digest string) {
	var env dsse.Envelope
	if json.Unmarshal(raw, &env) != nil {
		return "", "", ""
	}
	if len(env.Signatures) > 0 {
		keyid = env.Signatures[0].KeyID
	}
	p, err := env.DecodePayload()
	if err != nil {
		return "", keyid, ""
	}
	var x struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(p, &x)
	sum := sha256.Sum256(p)
	return x.Nonce, keyid, hex.EncodeToString(sum[:])
}

func (m *HostInventory) takeVerifySlot() bool {
	select {
	case m.verifySlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m *HostInventory) giveVerifySlotBack() { <-m.verifySlots }

// readBody reads a request body only when it is affordable: the
// Content-Length must be declared and at most max, and that many bytes must
// fit into the body budget (pool), which stays reserved until done is
// called. The body must arrive at MinBodyRate. Nothing is read otherwise.
func (m *HostInventory) readBody(w http.ResponseWriter, r *http.Request, max int, pool *byteBudget) (raw []byte, done func(), res bodyResult) {
	n := r.ContentLength
	switch {
	case n < 0:
		return nil, nil, bodyNoLength
	case n > int64(max):
		return nil, nil, bodyOversize
	}
	if !pool.take(n) {
		return nil, nil, bodyBusy
	}
	done = func() { pool.give(n) }
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(2*time.Second + time.Duration(n*int64(time.Second)/m.agentLimits.MinBodyRate)))
	buf := make([]byte, n)
	if _, err := io.ReadFull(http.MaxBytesReader(w, r.Body, n), buf); err != nil {
		done()
		return nil, nil, bodyBroken
	}
	// The deadline is for the body only. Once the body is read, net/http
	// watches the connection with a background read; a deadline that
	// expired then would cancel the request's context during the
	// verification and the store write (a busy store waits up to 10 s).
	_ = rc.SetReadDeadline(time.Time{})
	return buf, done, bodyOK
}

// closeConnectionAfterAnswer is for a body that was not read (no draining of
// attacker-sized bodies).
func closeConnectionAfterAnswer(w http.ResponseWriter) { w.Header().Set("Connection", "close") }

// debugLogger routes net/http's own messages (TLS handshake errors of
// scanners, timeouts) to debug level: a flood must not flood the log.
func debugLogger(l *slog.Logger) *log.Logger { return slog.NewLogLogger(l.Handler(), slog.LevelDebug) }

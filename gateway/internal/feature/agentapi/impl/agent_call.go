package impl

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
)

// agentCall is a call with a valid token. The handler notes in it what the call log
// keeps.
type agentCall struct {
	token     *store.AgentToken
	operation string
	rows      int
}

// asActor is who the rules and their exceptions name as the author of a change.
func (c *agentCall) asActor() ruleset.Actor {
	return ruleset.Actor{Kind: author.Agent, TokenID: c.token.ID, Label: c.token.Label}
}

type agentCallKey struct{}

// serveCall checks a call before any operation runs: the host, the token, its scope and
// its limits. An operation that writes checks the scope of its token itself.
func (s *AgentAPIService) serveCall(w http.ResponseWriter, r *http.Request, addr string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Header.Get("Origin") != "" || !hostOK(r.Host, addr) {
		writeProblem(w, http.StatusForbidden, "forbidden", "Requests from browsers or for another host are refused.")
		return
	}
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return
	}
	isWrite := s.isWriteCall(r)
	// The request test posts a sample and changes nothing (FEAT-13): it is a read.
	isTest := r.Method == http.MethodPost && r.URL.Path == prefix+"/rules/test"
	if !isWrite && !isTest && r.Method != http.MethodGet {
		writeProblem(w, http.StatusForbidden, "forbidden", "The agent API only reads, except the writes of rule repositories and rules, single blocks, rule exceptions and the crawler policy.")
		return
	}
	token, ok := s.authenticate(r)
	if !ok {
		s.refusedCall(r, nil, "")
		w.Header().Set("WWW-Authenticate", `Bearer realm="schild-agent"`)
		writeProblem(w, http.StatusUnauthorized, "unauthenticated", "Missing, unknown, expired or revoked token.")
		return
	}
	// A write answers scope_required itself, so a refusal is in the call log.
	if !isWrite && !contractapi.CanRead(token.Scope) && !(token.Scope == contractapi.ScopeExportRead && r.URL.Path == prefix+"/monitoring/buckets") {
		s.refusedCall(r, token, "")
		writeProblem(w, http.StatusForbidden, "forbidden", "This token's scope does not allow this operation.")
		return
	}
	writeOperation := ""
	if isWrite {
		writeOperation = s.writes.op(r)
	}
	release, retry := s.admit(token)
	if release == nil {
		s.refusedCall(r, token, writeOperation)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Too many requests for this token.")
		s.countRefused(token.ID)
		return
	}
	defer release()
	// What one token may write into the audit log in an hour
	// (audit.TokenEntriesPerHour; blocks have their own bound).
	if isWrite && auditedWrite(writeOperation) {
		if ok, retry := s.auditLog.BudgetLeft(token.ID); !ok {
			s.refusedCall(r, token, writeOperation)
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			writeProblem(w, http.StatusTooManyRequests, "change_budget", "This token wrote as many changes into the audit log as one token may in an hour.")
			s.logCall(store.AgentCall{TokenID: token.ID, Time: s.now(), Op: writeOperation, Status: http.StatusTooManyRequests})
			return
		}
	}
	call := &agentCall{token: token}
	r = r.WithContext(context.WithValue(r.Context(), agentCallKey{}, call))
	if strings.HasSuffix(r.URL.Path, "/monitoring/stream") || strings.HasSuffix(r.URL.Path, "/events/stream") {
		// The token's expiry ends the stream.
		ctx, cancel := context.WithTimeout(r.Context(), token.Expires.Sub(s.now()))
		defer cancel()
		r = r.WithContext(ctx)
		go s.endWhenRevoked(ctx, cancel, r)
		answer := &countingAnswer{ResponseWriter: w, status: 200}
		s.mux.ServeHTTP(answer, r)
		s.logCall(store.AgentCall{TokenID: token.ID, Time: s.now(), Op: call.operation, Status: answer.status, Bytes: answer.bytes})
		return
	}
	// Everything else is buffered so the 1 MiB cap holds.
	answer := &bufferedAnswer{header: http.Header{}, status: 200}
	s.mux.ServeHTTP(answer, r)
	// A write the handler refused for the scope of its token.
	if isWrite && answer.status == http.StatusForbidden {
		s.refusedCall(r, token, call.operation)
	}
	if answer.body.Len() > contractapi.MaxBytes {
		answer = &bufferedAnswer{header: http.Header{}}
		writeProblem(answer, http.StatusInternalServerError, "internal", "The answer would exceed 1 MiB; narrow the request.")
	}
	for k, v := range answer.header {
		w.Header()[k] = v
	}
	w.WriteHeader(answer.status)
	_, _ = w.Write(answer.body.Bytes())
	s.logCall(store.AgentCall{TokenID: token.ID, Time: s.now(), Op: call.operation, Status: answer.status, Rows: call.rows, Bytes: int64(answer.body.Len())})
}

// hostOK: the Host header names this listener (DNS rebinding guard).
func hostOK(host, addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	h, p, err := net.SplitHostPort(host)
	if err != nil || p != port {
		return false
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *AgentAPIService) authenticate(r *http.Request) (*store.AgentToken, bool) {
	header := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || !contractapi.ValidToken(token) {
		return nil, false
	}
	hash := contractapi.HashToken(token)
	stored, err := s.store.AgentTokenByHash(r.Context(), hash)
	if err != nil || subtle.ConstantTimeCompare([]byte(stored.Hash), []byte(hash)) != 1 || !stored.Active(s.now()) {
		return nil, false
	}
	return stored, true
}

// streamRecheck is how often an open stream checks its token again.
const streamRecheck = 15 * time.Second

// endWhenRevoked cancels an open stream once its token no longer
// authenticates. The token was checked when the stream began; revocation
// with `schild token revoke` only writes the store, so the stream reads it
// again every streamRecheck (the expiry ends it through its deadline). Stop ends
// it too: the client goes on with the config that runs then.
func (s *AgentAPIService) endWhenRevoked(ctx context.Context, cancel context.CancelFunc, r *http.Request) {
	every := s.streamCheck
	if every <= 0 {
		every = streamRecheck
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopping:
			cancel()
			return
		case <-t.C:
			if _, ok := s.authenticate(r); !ok {
				cancel()
				return
			}
		}
	}
}

// writeProblem answers with an RFC 9457 problem. The code is stable, the detail is not.
func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	problem.Write(w, status, code, detail)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

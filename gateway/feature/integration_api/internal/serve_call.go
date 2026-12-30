package internal

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
)

// serveCall guards a call of the API and runs the operation the route names:
// browser calls, foreign hosts and paths outside the prefix are refused
// before any work, then the overall capacity, the caller's token, its
// per-key or per-session limit, the route's guard and the session's
// capability decide what happens. The answer is buffered, so an answer that
// would exceed 1 MiB becomes an internal error instead of a partial body.
func (s *IntegrationAPIService) serveCall(w http.ResponseWriter, r *http.Request, addr string) {
	if !s.admitCall(w, r, addr) {
		return
	}
	_, pattern := s.mux.Handler(r)
	op, known := s.operations[pattern]
	// All portals together: the dashboard of the operator stays usable.
	leave, ok := s.enterCall(w)
	if !ok {
		return
	}
	defer leave()
	caller, ok := s.authenticate(r)
	if !ok {
		s.noteRefusedCall(r, nil)
		w.Header().Set("WWW-Authenticate", `Bearer realm="schild-integration"`)
		writeProblem(w, http.StatusUnauthorized, "unauthenticated", "Missing, unknown, expired, ended or revoked portal key or session. The token goes into the Authorization header only.")
		return
	}
	caller.op = op
	leaveLimit, ok := s.enterLimit(w, r, caller)
	if !ok {
		return
	}
	defer leaveLimit()
	if !known {
		// After the authentication, so a caller without a key learns no
		// route. A known path with another method is no route either.
		writeProblem(w, http.StatusNotFound, "not_found", "No such operation in the integration API.")
		return
	}
	if !s.allowed(w, r, caller) {
		return
	}
	s.dispatch(w, r, op, caller)
}

// admitCall sets the response headers and refuses a call from a browser, for
// another host or outside the API's path prefix.
func (s *IntegrationAPIService) admitCall(w http.ResponseWriter, r *http.Request, addr string) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The API is called by the backend of a portal. A browser sends Origin
	// on every call that could change something; none is answered.
	if r.Header.Get("Origin") != "" || !s.hostOK(r.Host, addr) {
		writeProblem(w, http.StatusForbidden, "forbidden", "Calls from a browser or for another host are refused.")
		return false
	}
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the integration API.")
		return false
	}
	return true
}

// hostOK: the Host header names this listener or one of allowed_hosts (DNS
// rebinding guard).
func (s *IntegrationAPIService) hostOK(host, addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		// Without a port: the default port of the scheme.
		h, p = host, ""
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	listenHost, _, _ := net.SplitHostPort(addr)
	lip := net.ParseIP(strings.Trim(listenHost, "[]"))
	if p != "" && p != port {
		return false
	}
	if p == "" {
		// Only a name of allowed_hosts may come without the port, behind
		// nothing: the listener's own address always carries it.
		return slices.Contains(s.settings.AllowedHosts, h) && (port == "443" || port == "80")
	}
	if slices.Contains(s.settings.AllowedHosts, h) {
		return true
	}
	ip := net.ParseIP(h)
	if lip != nil && lip.IsLoopback() {
		return h == "localhost" || (ip != nil && ip.IsLoopback())
	}
	return ip != nil && lip != nil && ip.Equal(lip)
}

// enterCall takes a slot of the overall capacity; the returned function
// returns it. ok false: the caller has been answered 429.
func (s *IntegrationAPIService) enterCall(w http.ResponseWriter) (leave func(), ok bool) {
	select {
	case s.runningCalls <- struct{}{}:
		return func() { <-s.runningCalls }, true
	default:
		w.Header().Set("Retry-After", "1")
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Too many calls of all portals at once.")
		return nil, false
	}
}

// enterLimit takes a slot of the per-key or per-session limit; the returned
// function releases it. ok false: the caller has been answered 429.
func (s *IntegrationAPIService) enterLimit(w http.ResponseWriter, r *http.Request, caller *portalCaller) (release func(), ok bool) {
	limitKey := caller.key.ID
	if caller.session != nil {
		limitKey = caller.session.ID
	}
	leave, retry := s.callLimits.admit(limitKey, s.settings.RequestsPerMinutePerKey, s.settings.MaxConcurrentPerKey, s.now())
	if leave != nil {
		return leave, true
	}
	s.noteRefusedCall(r, caller)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Too many calls with this key or session.")
	return nil, false
}

// dispatch runs the operation with the caller in the context, the session's
// deadline and, for a write, the audit origin, and writes the buffered
// answer back.
func (s *IntegrationAPIService) dispatch(w http.ResponseWriter, r *http.Request, op operation, caller *portalCaller) {
	ctx := context.WithValue(r.Context(), callerContextKey{}, caller)
	if caller.session != nil {
		// A session ends with its time, also a long call.
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.Now().Add(time.Unix(caller.session.Expires, 0).Sub(s.now())))
		defer cancel()
	}
	if op.write {
		ctx = audit_log.WithOrigin(ctx, audit_log.Origin{Operation: audit_log.OperationThrough(author.Integration, op.id),
			Actor: audit_log.Integration(caller.key.ID, caller.key.Label, contract.ShortSession(caller.session.ID), caller.session.Actor), Address: callerAddress(r)})
	}
	answer := &bufferedAnswer{header: http.Header{}, status: 200}
	s.mux.ServeHTTP(answer, r.WithContext(ctx))
	if answer.body.Len() > contract.MaxBytes {
		answer = &bufferedAnswer{header: http.Header{}}
		writeProblem(answer, http.StatusInternalServerError, "internal", "The answer would exceed 1 MiB; narrow the request.")
	}
	for k, v := range answer.header {
		w.Header()[k] = v
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(answer.status)
	_, _ = w.Write(answer.body.Bytes())
}

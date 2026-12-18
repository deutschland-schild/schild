// Package integrationapi is the integration API of `schild run` (MVP-35,
// D107, contracts/api/integration.openapi.yaml): the backend of a hoster's
// or an agency's portal opens a short session for one website with its
// portal key and reads that website's traffic and events with it, and sets
// its rule exceptions. Customers never sign in to schild.
//
// The API has a listener of its own. No route of the dashboard or the agent
// API is served on it, and a token of one is never accepted on another: a
// portal key and a session token have their own formats and are looked up
// in their own store.
//
// A session is bound to one website. No handler takes a website from the
// request: it comes from the verified token, and every read of the store,
// the rings and the audit log names it. An id of another website (an
// event, an exception) answers as an id nobody knows.
package integrationapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/platform/portalkeys"
	"github.com/deutschland-schild/schild/gateway/internal/sites"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

const prefix = contract.Prefix

// Server serves the integration API.
type Server struct {
	St      *store.Store
	Keys    *portalkeys.Store
	Monitor *monitoring.Monitor
	Sites   *sites.Registry
	Config  func() *config.Site
	// Website returns the detail of a website as the dashboard shows it.
	// Only its label, hosts, protection and status leave this API.
	Website func(ctx context.Context, id string, now time.Time) (websites.Detail, bool)
	// Exceptions: the rule exceptions (nil: their operations answer 404).
	Exceptions *ExceptionDeps
	// Allowlist: website-scoped own IPs (nil: their operations answer 404).
	Allowlist *AllowlistDeps
	// Blocks: website-scoped manual blocks and incident releases (nil: 404).
	Blocks *BlockDeps
	// Access: per-website access protection and maintenance mode (nil: 404).
	Access *AccessDeps
	// Audit is the audit log; nil in tests of a part.
	Audit *auditlog.Log
	Log   *slog.Logger
	Now   func() time.Time

	once   sync.Once
	mux    *http.ServeMux
	ops    map[string]operation // pattern -> operation
	pseudo []byte
	limits limiter
	total  chan struct{}
	writes writeBudget
	cache  reportCache
}

// who may call an operation.
const (
	byKey     = "key"
	bySession = "session"
	byAny     = "any"
)

type operation struct {
	id string
	// by is byKey, bySession or byAny.
	by string
	// capability the session needs; "" for none.
	capability string
	// anyOf: the session needs at least one of these capabilities.
	anyOf []string
	write bool
}

type ctxKey struct{}

// caller is the verified caller of a call.
type caller struct {
	key *portalkeys.Key
	// session is nil for a call with the portal key itself.
	session *contract.Claims
	op      operation
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) cfg() *config.IntegrationAPI { return &s.Config().IntegrationAPI }

// Problem writes an RFC 9457 problem with a stable code.
func Problem(w http.ResponseWriter, status int, code, detail string) {
	monitoring.Problem(w, status, code, detail)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Operation ids, as in the OpenAPI document.
const (
	OpOpenAPI              = "getOpenAPI"
	OpOpenSession          = "openSession"
	OpListWebsites         = "listWebsites"
	OpGetSession           = "getSession"
	OpEndSession           = "endSession"
	OpGetWebsite           = "getWebsite"
	OpGetReport            = "getReport"
	OpGetBreakdown         = "getBreakdown"
	OpGetRealtime          = "getRealtime"
	OpListEvents           = "listEvents"
	OpGetEvent             = "getEvent"
	OpSuggestException     = "suggestException"
	OpListExceptions       = "listExceptions"
	OpCreateException      = "createException"
	OpRemoveException      = "removeException"
	OpListAllowlist        = "listAllowlist"
	OpCreateAllowlistEntry = "createAllowlistEntry"
	OpRemoveAllowlistEntry = "removeAllowlistEntry"
	OpListBlocks           = "listBlocks"
	OpCreateBlock          = "createBlock"
	OpRemoveBlock          = "removeBlock"
	OpReleaseBlock         = "releaseBlock"
	OpGetAccess            = "getAccess"
	OpSetAccess            = "setAccess"
	OpRemoveAccess         = "removeAccess"
	OpSetMaintenance       = "setMaintenance"
	OpListChanges          = "listChanges"
)

// Operations lists the operations the server serves: pattern -> id, the
// capability it needs and who calls it (tests against the OpenAPI document).
func (s *Server) Operations() map[string][3]string {
	s.init()
	out := map[string][3]string{}
	for p, o := range s.ops {
		out[p] = [3]string{o.id, o.capability, o.by}
	}
	return out
}

// Handler returns the handler for a listener on addr.
func (s *Server) Handler(addr string) http.Handler {
	s.init()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, addr) })
}

// hostOK: the Host header names this listener or one of allowed_hosts (DNS
// rebinding guard).
func (s *Server) hostOK(host, addr string) bool {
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
		return slices.Contains(s.cfg().AllowedHosts, h) && (port == "443" || port == "80")
	}
	if slices.Contains(s.cfg().AllowedHosts, h) {
		return true
	}
	ip := net.ParseIP(h)
	if lip != nil && lip.IsLoopback() {
		return h == "localhost" || (ip != nil && ip.IsLoopback())
	}
	return ip != nil && lip != nil && ip.Equal(lip)
}

func peer(r *http.Request) string {
	p, _ := clientip.Peer(r.RemoteAddr)
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

// refused notes a call the API turned away in the audit log.
func (s *Server) refused(r *http.Request, c *caller) {
	call := auditlog.RefusedCall{Action: "integration_api.call", Operation: auditlog.WayIntegration + ":any", Actor: auditlog.Actor{Kind: auditlog.WayIntegration}, Address: peer(r)}
	if c != nil && c.key != nil {
		call.Actor = auditlog.Integration(c.key.ID, c.key.Label, "", "")
		if c.op.write {
			if a := writeAction[c.op.id]; a != "" {
				call.Action, call.Operation = a, auditlog.WayIntegration+":"+c.op.id
			}
		}
	}
	s.Audit.Refused(call)
}

// writeAction is the audit action of a write operation.
var writeAction = map[string]string{
	OpCreateException:      "rule_exception.set",
	OpRemoveException:      "rule_exception.remove",
	OpCreateAllowlistEntry: "allowlist.add",
	OpRemoveAllowlistEntry: "allowlist.remove",
	OpCreateBlock:          "block.set",
	OpRemoveBlock:          "block.lift",
	OpReleaseBlock:         "block.lift",
	OpSetAccess:            "access_lock.set",
	OpRemoveAccess:         "access_lock.remove",
	OpSetMaintenance:       "maintenance.set",
}

// serve guards a call of the API and runs the operation the route names:
// browser calls, foreign hosts and paths outside the prefix are refused
// before any work, then the overall capacity, the caller's token, its
// per-key or per-session limit, the route's guard and the session's
// capability decide what happens. The answer is buffered, so an answer that
// would exceed 1 MiB becomes an internal error instead of a partial body.
func (s *Server) serve(w http.ResponseWriter, r *http.Request, addr string) {
	if !s.admitCall(w, r, addr) {
		return
	}
	_, pattern := s.mux.Handler(r)
	op, known := s.ops[pattern]
	// All portals together: the dashboard of the operator stays usable.
	leave, ok := s.enterCall(w)
	if !ok {
		return
	}
	defer leave()
	c, ok := s.authenticate(r)
	if !ok {
		s.refused(r, nil)
		w.Header().Set("WWW-Authenticate", `Bearer realm="schild-integration"`)
		Problem(w, http.StatusUnauthorized, "unauthenticated", "Missing, unknown, expired, ended or revoked portal key or session. The token goes into the Authorization header only.")
		return
	}
	c.op = op
	leaveLimit, ok := s.enterLimit(w, r, c)
	if !ok {
		return
	}
	defer leaveLimit()
	if !known {
		// After the authentication, so a caller without a key learns no
		// route. A known path with another method is no route either.
		Problem(w, http.StatusNotFound, "not_found", "No such operation in the integration API.")
		return
	}
	if !s.allowed(w, r, c) {
		return
	}
	s.dispatch(w, r, op, c)
}

// admitCall sets the response headers and refuses a call from a browser, for
// another host or outside the API's path prefix.
func (s *Server) admitCall(w http.ResponseWriter, r *http.Request, addr string) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The API is called by the backend of a portal. A browser sends Origin
	// on every call that could change something; none is answered.
	if r.Header.Get("Origin") != "" || !s.hostOK(r.Host, addr) {
		Problem(w, http.StatusForbidden, "forbidden", "Calls from a browser or for another host are refused.")
		return false
	}
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		Problem(w, http.StatusForbidden, "forbidden", "Not part of the integration API.")
		return false
	}
	return true
}

// enterCall takes a slot of the overall capacity; the returned function
// returns it. ok false: the caller has been answered 429.
func (s *Server) enterCall(w http.ResponseWriter) (leave func(), ok bool) {
	select {
	case s.total <- struct{}{}:
		return func() { <-s.total }, true
	default:
		w.Header().Set("Retry-After", "1")
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many calls of all portals at once.")
		return nil, false
	}
}

// enterLimit takes a slot of the per-key or per-session limit; the returned
// function releases it. ok false: the caller has been answered 429.
func (s *Server) enterLimit(w http.ResponseWriter, r *http.Request, c *caller) (release func(), ok bool) {
	limitKey := c.key.ID
	if c.session != nil {
		limitKey = c.session.ID
	}
	rel, retry := s.limits.admit(limitKey, s.cfg().RequestsPerMinute, s.cfg().MaxConcurrent, s.now())
	if rel != nil {
		return rel, true
	}
	s.refused(r, c)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many calls with this key or session.")
	return nil, false
}

// allowed checks the route's guard and the session's capabilities, and
// refuses the call in the audit log when they do not hold.
func (s *Server) allowed(w http.ResponseWriter, r *http.Request, c *caller) bool {
	op := c.op
	switch {
	case op.by == byKey && c.session != nil:
		Problem(w, http.StatusForbidden, "forbidden", "This operation is called with the portal key, not with a session.")
		return false
	case op.by == bySession && c.session == nil:
		Problem(w, http.StatusForbidden, "forbidden", "This operation is called with a session of one website (openSession), not with the portal key.")
		return false
	}
	if op.capability != "" && !slices.Contains(c.session.Capabilities, op.capability) {
		s.refused(r, c)
		Problem(w, http.StatusForbidden, contract.CodeCapability, "This session does not hold "+op.capability+". Open a session that names it; the portal key has to allow it for this website.")
		return false
	}
	if len(op.anyOf) > 0 && !hasAnyCapability(c.session.Capabilities, op.anyOf) {
		s.refused(r, c)
		Problem(w, http.StatusForbidden, contract.CodeCapability, "This session needs one of "+strings.Join(op.anyOf, ", ")+".")
		return false
	}
	return true
}

// hasAnyCapability reports whether the session holds at least one of want.
func hasAnyCapability(have, want []string) bool {
	for _, w := range want {
		if slices.Contains(have, w) {
			return true
		}
	}
	return false
}

// dispatch runs the operation with the caller in the context, the session's
// deadline and, for a write, the audit origin, and writes the buffered
// answer back.
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request, op operation, c *caller) {
	ctx := context.WithValue(r.Context(), ctxKey{}, c)
	if c.session != nil {
		// A session ends with its time, also a long call.
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.Now().Add(time.Unix(c.session.Expires, 0).Sub(s.now())))
		defer cancel()
	}
	if op.write {
		ctx = auditlog.WithOrigin(ctx, auditlog.Origin{Operation: auditlog.WayIntegration + ":" + op.id,
			Actor: auditlog.Integration(c.key.ID, c.key.Label, contract.ShortSession(c.session.ID), c.session.Actor), Address: peer(r)})
	}
	bw := &bufWriter{h: http.Header{}, status: 200}
	s.mux.ServeHTTP(bw, r.WithContext(ctx))
	if bw.buf.Len() > contract.MaxBytes {
		bw = &bufWriter{h: http.Header{}}
		Problem(bw, http.StatusInternalServerError, "internal", "The answer would exceed 1 MiB; narrow the request.")
	}
	for k, v := range bw.h {
		w.Header()[k] = v
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(bw.status)
	_, _ = w.Write(bw.buf.Bytes())
}

// authenticate reads the bearer token of the Authorization header: a portal
// key or a session token. A token in the URL or in a cookie is never read.
func (s *Server) authenticate(r *http.Request) (*caller, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(tok) > contract.MaxSessionToken {
		return nil, false
	}
	now := s.now()
	ctx := r.Context()
	if contract.ValidKey(tok) {
		k, err := s.Keys.ByHash(ctx, contract.HashKey(tok))
		if err != nil || !k.Active(now) {
			return nil, false
		}
		return &caller{key: k}, true
	}
	if !strings.HasPrefix(tok, contract.SessionPrefix) {
		return nil, false
	}
	peek, err := contract.PeekSession(tok)
	if err != nil {
		return nil, false
	}
	k, err := s.Keys.ByID(ctx, peek.Key)
	if err != nil {
		return nil, false
	}
	c, err := contract.VerifySession(k.SigningKey(), tok)
	if err != nil || !k.Active(now) {
		return nil, false
	}
	if now.Unix() >= c.Expires || now.Unix() < c.Issued-60 {
		return nil, false
	}
	// What the key allows for the website now is the ceiling of every
	// call, not only of the opening: rights taken from a website end the
	// sessions that hold them.
	if !s.sessionRightsHold(ctx, k, c) {
		return nil, false
	}
	// The website left the gateway: its session ends with it.
	if _, ok := s.Sites.View().Website(c.Website); !ok {
		return nil, false
	}
	return &caller{key: k, session: &c}, true
}

// sessionRightsHold checks the session against what its key allows for the
// website right now and against the list of ended sessions.
func (s *Server) sessionRightsHold(ctx context.Context, k *portalkeys.Key, c contract.Claims) bool {
	rights := k.Rights(c.Website)
	for _, want := range c.Capabilities {
		if !slices.Contains(rights, want) {
			return false
		}
	}
	if c.Addresses == contract.AddressesFull && !slices.Contains(rights, contract.CapAddressesFull) {
		return false
	}
	ended, err := s.Keys.IsEnded(ctx, c.ID)
	return err == nil && !ended
}

func callerOf(r *http.Request) *caller {
	c, _ := r.Context().Value(ctxKey{}).(*caller)
	return c
}

// pseudonymKey is the key of the client pseudonyms of one website, derived
// from the gateway's key: two websites cannot compare their visitors.
func (s *Server) pseudonymKey(website string) []byte {
	m := hmac.New(sha256.New, s.pseudo)
	m.Write([]byte("schild-integration-website-v1\x00" + website))
	return m.Sum(nil)
}

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, contract.MaxBody+1))
	if err != nil || len(body) > contract.MaxBody || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		Problem(w, http.StatusBadRequest, "invalid", "Send application/json, at most 4 KiB.")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		Problem(w, http.StatusBadRequest, "invalid", "The body is not valid JSON of this operation, or it holds a field the operation does not know.")
		return false
	}
	return true
}

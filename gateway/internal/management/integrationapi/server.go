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
	"errors"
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
	OpOpenAPI         = "getOpenAPI"
	OpOpenSession     = "openSession"
	OpListWebsites    = "listWebsites"
	OpGetSession      = "getSession"
	OpEndSession      = "endSession"
	OpGetWebsite      = "getWebsite"
	OpGetReport       = "getReport"
	OpGetBreakdown    = "getBreakdown"
	OpGetRealtime     = "getRealtime"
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

func (s *Server) init() {
	s.once.Do(func() {
		k, err := s.St.PseudonymKey(context.Background())
		if err != nil {
			k = contract.NewSignKey()
		}
		s.pseudo = k
		s.total = make(chan struct{}, max(1, s.cfg().MaxConcurrentTotal))
		s.ops = map[string]operation{}
		mux := http.NewServeMux()
		h := func(pattern string, op operation, f http.HandlerFunc) {
			s.ops[pattern] = op
			mux.HandleFunc(pattern, f)
		}
		h("GET "+prefix+"/openapi.json", operation{id: OpOpenAPI, by: byAny}, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(contract.OpenAPI)
		})
		h("POST "+prefix+"/sessions", operation{id: OpOpenSession, by: byKey}, s.openSession)
		h("GET "+prefix+"/websites", operation{id: OpListWebsites, by: byKey}, s.listWebsites)
		h("GET "+prefix+"/session", operation{id: OpGetSession, by: bySession}, s.getSession)
		h("DELETE "+prefix+"/session", operation{id: OpEndSession, by: bySession}, s.endSession)
		h("GET "+prefix+"/website", operation{id: OpGetWebsite, by: bySession}, s.getWebsite)
		h("GET "+prefix+"/report", operation{id: OpGetReport, by: bySession, capability: contract.CapTrafficRead}, s.getReport)
		h("GET "+prefix+"/breakdown", operation{id: OpGetBreakdown, by: bySession, capability: contract.CapTrafficRead}, s.getBreakdown)
		h("GET "+prefix+"/realtime", operation{id: OpGetRealtime, by: bySession, capability: contract.CapTrafficRead}, s.getRealtime)
		h("GET "+prefix+"/events", operation{id: OpListEvents, by: bySession, capability: contract.CapEventsRead}, s.listEvents)
		h("GET "+prefix+"/events/{event}", operation{id: OpGetEvent, by: bySession, capability: contract.CapEventsRead}, s.getEvent)
		h("GET "+prefix+"/events/{event}/exception", operation{id: OpSuggestException, by: bySession, capability: contract.CapEventsRead}, s.suggestException)
		h("GET "+prefix+"/exceptions", operation{id: OpListExceptions, by: bySession, capability: contract.CapExceptionsWrite}, s.listExceptions)
		h("POST "+prefix+"/exceptions", operation{id: OpCreateException, by: bySession, capability: contract.CapExceptionsWrite, write: true}, s.createException)
		h("POST "+prefix+"/exceptions/{id}/remove", operation{id: OpRemoveException, by: bySession, capability: contract.CapExceptionsWrite, write: true}, s.removeException)
		h("GET "+prefix+"/allowlist", operation{id: OpListAllowlist, by: bySession, capability: contract.CapAllowlistWrite}, s.listAllowlist)
		h("POST "+prefix+"/allowlist", operation{id: OpCreateAllowlistEntry, by: bySession, capability: contract.CapAllowlistWrite, write: true}, s.createAllowlistEntry)
		h("DELETE "+prefix+"/allowlist/{id}", operation{id: OpRemoveAllowlistEntry, by: bySession, capability: contract.CapAllowlistWrite, write: true}, s.removeAllowlistEntry)
		h("GET "+prefix+"/blocks", operation{id: OpListBlocks, by: bySession, anyOf: []string{contract.CapBlocksWrite, contract.CapBlocksRelease}}, s.listBlocks)
		h("POST "+prefix+"/blocks", operation{id: OpCreateBlock, by: bySession, capability: contract.CapBlocksWrite, write: true}, s.createBlock)
		h("DELETE "+prefix+"/blocks/{id}", operation{id: OpRemoveBlock, by: bySession, capability: contract.CapBlocksWrite, write: true}, s.removeBlock)
		h("POST "+prefix+"/blocks/{incident}/release", operation{id: OpReleaseBlock, by: bySession, capability: contract.CapBlocksRelease, write: true}, s.releaseBlock)
		h("GET "+prefix+"/access", operation{id: OpGetAccess, by: bySession, capability: contract.CapAccessWrite}, s.getAccess)
		h("PUT "+prefix+"/access", operation{id: OpSetAccess, by: bySession, capability: contract.CapAccessWrite, write: true}, s.setAccess)
		h("DELETE "+prefix+"/access", operation{id: OpRemoveAccess, by: bySession, capability: contract.CapAccessWrite, write: true}, s.removeAccess)
		h("PUT "+prefix+"/maintenance", operation{id: OpSetMaintenance, by: bySession, capability: contract.CapAccessWrite, write: true}, s.setMaintenance)
		h("GET "+prefix+"/changes", operation{id: OpListChanges, by: bySession, anyOf: []string{contract.CapExceptionsWrite, contract.CapAllowlistWrite, contract.CapBlocksWrite, contract.CapBlocksRelease, contract.CapAccessWrite}}, s.listChanges)
		s.mux = mux
	})
}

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

func (s *Server) serve(w http.ResponseWriter, r *http.Request, addr string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The API is called by the backend of a portal. A browser sends Origin
	// on every call that could change something; none is answered.
	if r.Header.Get("Origin") != "" || !s.hostOK(r.Host, addr) {
		Problem(w, http.StatusForbidden, "forbidden", "Calls from a browser or for another host are refused.")
		return
	}
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		Problem(w, http.StatusForbidden, "forbidden", "Not part of the integration API.")
		return
	}
	_, pattern := s.mux.Handler(r)
	op, known := s.ops[pattern]
	// All portals together: the dashboard of the operator stays usable.
	select {
	case s.total <- struct{}{}:
		defer func() { <-s.total }()
	default:
		w.Header().Set("Retry-After", "1")
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many calls of all portals at once.")
		return
	}
	c, ok := s.authenticate(r)
	if !ok {
		s.refused(r, nil)
		w.Header().Set("WWW-Authenticate", `Bearer realm="schild-integration"`)
		Problem(w, http.StatusUnauthorized, "unauthenticated", "Missing, unknown, expired, ended or revoked portal key or session. The token goes into the Authorization header only.")
		return
	}
	c.op = op
	limitKey := c.key.ID
	if c.session != nil {
		limitKey = c.session.ID
	}
	release, retry := s.limits.admit(limitKey, s.cfg().RequestsPerMinute, s.cfg().MaxConcurrent, s.now())
	if release == nil {
		s.refused(r, c)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many calls with this key or session.")
		return
	}
	defer release()
	if !known {
		// After the authentication, so a caller without a key learns no
		// route. A known path with another method is no route either.
		Problem(w, http.StatusNotFound, "not_found", "No such operation in the integration API.")
		return
	}
	switch {
	case op.by == byKey && c.session != nil:
		Problem(w, http.StatusForbidden, "forbidden", "This operation is called with the portal key, not with a session.")
		return
	case op.by == bySession && c.session == nil:
		Problem(w, http.StatusForbidden, "forbidden", "This operation is called with a session of one website (openSession), not with the portal key.")
		return
	}
	if op.capability != "" && !slices.Contains(c.session.Capabilities, op.capability) {
		s.refused(r, c)
		Problem(w, http.StatusForbidden, contract.CodeCapability, "This session does not hold "+op.capability+". Open a session that names it; the portal key has to allow it for this website.")
		return
	}
	if len(op.anyOf) > 0 {
		has := false
		for _, want := range op.anyOf {
			if slices.Contains(c.session.Capabilities, want) {
				has = true
				break
			}
		}
		if !has {
			s.refused(r, c)
			Problem(w, http.StatusForbidden, contract.CodeCapability, "This session needs one of "+strings.Join(op.anyOf, ", ")+".")
			return
		}
	}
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
	rights := k.Rights(c.Website)
	for _, want := range c.Capabilities {
		if !slices.Contains(rights, want) {
			return nil, false
		}
	}
	if c.Addresses == contract.AddressesFull && !slices.Contains(rights, contract.CapAddressesFull) {
		return nil, false
	}
	if ended, err := s.Keys.IsEnded(ctx, c.ID); err != nil || ended {
		return nil, false
	}
	// The website left the gateway: its session ends with it.
	if _, ok := s.Sites.View().Website(c.Website); !ok {
		return nil, false
	}
	return &caller{key: k, session: &c}, true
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

// ---------------------------------------------------------------- sessions

// SessionRequest is the body of openSession.
type SessionRequest struct {
	Website      string   `json:"website"`
	Capabilities []string `json:"capabilities"`
	Actor        string   `json:"actor"`
	TTLS         int      `json:"ttl_s,omitempty"`
	Addresses    string   `json:"addresses,omitempty"`
}

// Session is the answer of openSession (with the token) and getSession.
type Session struct {
	Token        string   `json:"token,omitempty"`
	Website      string   `json:"website"`
	Capabilities []string `json:"capabilities"`
	Actor        string   `json:"actor"`
	Addresses    string   `json:"addresses"`
	ExpiresAt    string   `json:"expires_at"`
}

func (s *Server) openSession(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	var req SessionRequest
	if !readBody(w, r, &req) {
		return
	}
	caps, err := contract.CheckCapabilities(req.Capabilities)
	if err != nil {
		Problem(w, http.StatusBadRequest, "invalid", "capabilities: "+err.Error())
		return
	}
	if slices.Contains(caps, contract.CapAddressesFull) {
		Problem(w, http.StatusBadRequest, "invalid", "capabilities: addresses:full is a right of the key, not of a session. Ask for full addresses with addresses: full.")
		return
	}
	if !contract.ValidActor(req.Actor) {
		Problem(w, http.StatusBadRequest, "invalid", "actor: the portal's id of the person it acts for, 1 to 64 of A-Z a-z 0-9 . _ - (no name, no mail address).")
		return
	}
	ttl := req.TTLS
	if ttl == 0 {
		ttl = contract.DefaultTTL
	}
	if ttl < contract.MinTTL || ttl > contract.MaxTTL {
		Problem(w, http.StatusBadRequest, "invalid", "ttl_s: 60 to 3600.")
		return
	}
	addr := req.Addresses
	if addr == "" {
		addr = contract.AddressesNetwork
	}
	if addr != contract.AddressesNetwork && addr != contract.AddressesFull {
		Problem(w, http.StatusBadRequest, "invalid", "addresses: network or full.")
		return
	}
	if req.Website == "" || len(req.Website) > 253 {
		Problem(w, http.StatusBadRequest, "invalid", "website: the id of a website of this portal key (listWebsites).")
		return
	}
	// A website the key does not hold and a website nobody knows answer
	// alike: the key learns nothing of the websites of others.
	refuse := func() {
		s.refused(r, c)
		Problem(w, http.StatusForbidden, contract.CodeCapability, "The portal key does not allow this website or one of these capabilities for it. Nothing is cut silently: ask for what the key allows (listWebsites).")
	}
	if !c.key.Covers(req.Website) {
		refuse()
		return
	}
	if _, ok := s.Sites.View().Website(req.Website); !ok {
		refuse()
		return
	}
	rights := c.key.Rights(req.Website)
	for _, want := range caps {
		if !slices.Contains(rights, want) {
			refuse()
			return
		}
	}
	if addr == contract.AddressesFull && !slices.Contains(rights, contract.CapAddressesFull) {
		refuse()
		return
	}
	if rel, retry := s.limits.admit("open:"+c.key.ID, s.cfg().SessionsPerMinute, 1<<30, s.now()); rel == nil {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		Problem(w, http.StatusTooManyRequests, "rate_limited", "This portal key opened too many sessions in a minute.")
		return
	} else {
		rel()
	}
	now := s.now()
	// The session never outlives its key.
	exp := now.Add(time.Duration(ttl) * time.Second)
	if end := portalkeys.ParseTime(c.key.Expires); end.Before(exp) {
		exp = end
	}
	claims := contract.Claims{Key: c.key.ID, ID: contract.NewSessionID(), Website: req.Website, Capabilities: caps, Actor: req.Actor, Addresses: addr, Issued: now.Unix(), Expires: exp.Unix()}
	tok, err := contract.SignSession(c.key.SigningKey(), claims)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "The session could not be signed.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, Session{Token: tok, Website: claims.Website, Capabilities: caps, Actor: claims.Actor, Addresses: addr, ExpiresAt: ts(exp)})
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	writeJSON(w, Session{Website: c.Website, Capabilities: c.Capabilities, Actor: c.Actor, Addresses: c.Addresses, ExpiresAt: ts(time.Unix(c.Expires, 0))})
}

func (s *Server) endSession(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	err := s.Keys.End(context.WithoutCancel(r.Context()), c.ID, time.Unix(c.Expires, 0), s.now())
	if errors.Is(err, portalkeys.ErrEndedFull) {
		w.Header().Set("Retry-After", "60")
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many sessions were ended early within an hour; this one ends with its time.")
		return
	}
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "The session could not be ended; it ends with its time.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// KeyWebsite is one website of a portal key.
type KeyWebsite struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Capabilities []string `json:"capabilities"`
}

// KeyWebsites is the answer of listWebsites.
type KeyWebsites struct {
	Websites []KeyWebsite `json:"websites"`
	// Truncated: the key holds more websites than one answer lists.
	Truncated bool `json:"truncated"`
}

func (s *Server) listWebsites(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	out := KeyWebsites{Websites: []KeyWebsite{}}
	for _, ws := range s.Sites.View().Websites() {
		if !c.key.Covers(ws.ID) {
			continue
		}
		if len(out.Websites) == 1000 {
			out.Truncated = true
			break
		}
		out.Websites = append(out.Websites, KeyWebsite{ID: ws.ID, Label: text(ws.Label, 253), Capabilities: slices.Clone(c.key.Rights(ws.ID))})
	}
	writeJSON(w, out)
}

// ---------------------------------------------------------------- writers

type bufWriter struct {
	h      http.Header
	status int
	wrote  bool
	buf    bytes.Buffer
}

func (b *bufWriter) Header() http.Header { return b.h }
func (b *bufWriter) WriteHeader(code int) {
	if !b.wrote {
		b.status, b.wrote = code, true
	}
}
func (b *bufWriter) Write(p []byte) (int, error) {
	if !b.wrote {
		b.WriteHeader(200)
	}
	if b.buf.Len() > contract.MaxBytes+1 {
		return 0, errors.New("response too large")
	}
	return b.buf.Write(p)
}

// ---------------------------------------------------------------- limits

type credLimit struct {
	window   []time.Time
	inFlight int
}

// limiter bounds the calls per portal key and per session. Entries without
// a call in the last minute are dropped, so a portal that opens a session
// per visit leaves nothing behind.
type limiter struct {
	mu    sync.Mutex
	m     map[string]*credLimit
	swept time.Time
}

func (l *limiter) admit(key string, perMinute, concurrent int, now time.Time) (release func(), retry int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*credLimit{}
	}
	if now.Sub(l.swept) >= time.Minute {
		l.swept = now
		for k, c := range l.m {
			if c.inFlight == 0 && (len(c.window) == 0 || now.Sub(c.window[len(c.window)-1]) >= time.Minute) {
				delete(l.m, k)
			}
		}
	}
	c := l.m[key]
	if c == nil {
		c = &credLimit{}
		l.m[key] = c
	}
	cut := 0
	for cut < len(c.window) && now.Sub(c.window[cut]) >= time.Minute {
		cut++
	}
	c.window = c.window[cut:]
	if len(c.window) >= perMinute {
		return nil, max(1, int((time.Minute-now.Sub(c.window[0])).Seconds()+0.999))
	}
	if c.inFlight >= concurrent {
		return nil, 1
	}
	c.window = append(c.window, now)
	c.inFlight++
	return func() {
		l.mu.Lock()
		c.inFlight--
		l.mu.Unlock()
	}, 0
}

// writeBudget bounds the changes of one website and of all portals together
// in a rolling hour: every rule exception builds the rules again.
type writeBudget struct {
	mu      sync.Mutex
	website map[string][]time.Time
	all     []time.Time
}

func trim(ts []time.Time, now time.Time) []time.Time {
	cut := 0
	for cut < len(ts) && now.Sub(ts[cut]) >= time.Hour {
		cut++
	}
	return ts[cut:]
}

// take notes a change; ok false: the budget is used up, retry after seconds.
func (b *writeBudget) take(website string, perWebsite, total int, now time.Time) (ok bool, retry int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.website == nil {
		b.website = map[string][]time.Time{}
	}
	b.all = trim(b.all, now)
	ws := trim(b.website[website], now)
	wait := func(ts []time.Time) int { return max(1, int((time.Hour-now.Sub(ts[0])).Seconds()+0.999)) }
	switch {
	case len(ws) >= perWebsite:
		b.website[website] = ws
		return false, wait(ws)
	case len(b.all) >= total:
		return false, wait(b.all)
	}
	if len(ws) == 0 {
		// Websites without a change in the last hour leave the map.
		for k, v := range b.website {
			if v = trim(v, now); len(v) == 0 {
				delete(b.website, k)
			}
		}
	}
	b.website[website] = append(ws, now)
	b.all = append(b.all, now)
	return true, 0
}

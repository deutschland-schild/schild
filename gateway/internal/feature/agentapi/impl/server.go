package impl

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
)

const prefix = "/agent/v0"

// AgentAPIService is the agent API of one config: its routes and its listener.
type AgentAPIService struct {
	// dependencies
	core   modules.SchildCore
	St     *store.Store
	Events *eventlog.Log
	Sites  *sites.Registry
	Audit  *auditlog.Log
	Config func() *config.Site
	log    *slog.Logger
	// Exceptions are the rule exceptions (ADR-0006).
	Exceptions modules.AgentExceptions
	Blocks     *BlockDeps
	Firewall   *FirewallDeps
	Rules      *RuleDeps
	// Of other modules, taken when the routes are made. Each is nil in a build
	// without the module: Monitor and Requests with monitoring off as well.
	Monitor  monitoring.Monitor
	Requests reqring.Requests
	Repos    modules.RuleRepositories
	Bots     reqring.BotDirectory
	pages    modules.Pages

	// instantiated
	once   sync.Once // around mux, writes and key
	mux    *http.ServeMux
	writes *writeTable
	key    []byte
	// streamCheck overrides streamRecheck (tests).
	streamCheck time.Duration

	// state
	*AgentAPIState
	listener listener
	stopLog  func() // nil before Start
	stopOnce sync.Once
	stopping chan struct{} // closed by EndCalls or Stop
}

// NewAgentAPIService returns the agent API of a config. It counts on in st, which a reload
// hands from one config to the next.
func NewAgentAPIService(c modules.SchildCore, st *AgentAPIState) *AgentAPIService {
	s := &AgentAPIService{core: c, St: c.Store, Events: c.Events, Sites: c.Sites, Audit: c.Audit, Config: c.Config, log: c.Log,
		Exceptions:    c.ForAgentAPI.Exceptions,
		AgentAPIState: st, stopping: make(chan struct{})}
	s.Blocks, s.Rules = s.blockDeps(), s.ruleDeps()
	s.Firewall = &FirewallDeps{Blocks: s.firewallBlocks, firewallReports: &st.firewall}
	return s
}

type refusedKey struct {
	token  string
	minute int64
}

type ctxKey struct{}

type callInfo struct {
	token *store.AgentToken
	op    string
	rows  int
}

func (s *AgentAPIService) now() time.Time { return time.Now().UTC() }

func (s *AgentAPIService) cfg() *config.Site { return s.Config() }

// Problem writes a problem with a stable code.
func Problem(w http.ResponseWriter, status int, code, detail string) {
	problem.Write(w, status, code, detail)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// init makes the routes, when all modules of the config are there.
func (s *AgentAPIService) init() {
	s.once.Do(func() {
		k, err := s.St.PseudonymKey(context.Background())
		if err != nil {
			// Without the stored key pseudonyms still work, only not across restarts.
			k = make([]byte, 32)
			_, _ = rand.Read(k)
		}
		s.key = k
		s.findModules()
		s.mux, s.writes = http.NewServeMux(), newWriteTable()
		s.ownRoutes()
		s.moduleRoutes()
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			Problem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		})
	})
}

func (s *AgentAPIService) findModules() {
	// Two of a kind are refused with their config.
	if m, ok, _ := modules.Find[modules.Monitoring](s.core); ok {
		// A nil *T in an interface is not nil, so each is looked at.
		if n := m.Numbers(); n != nil {
			s.Monitor = n
		}
		if r := m.Requests(); r != nil {
			s.Requests = r
		}
	}
	s.pages, _, _ = modules.Find[modules.Pages](s.core)
	if m, ok, _ := modules.Find[modules.Rules](s.core); ok {
		s.Repos = m
	}
	if m, ok, _ := modules.Find[modules.Bots](s.core); ok && s.cfg().Monitoring.On() {
		s.Bots = m
	}
}

// route is one operation of this API.
type route struct {
	pattern, op string
	// writes: see agentapi.Route.
	writes bool
	serve  http.HandlerFunc
}

func (s *AgentAPIService) handle(rt route) {
	if rt.writes {
		s.writes.add(rt)
	}
	s.mux.HandleFunc(rt.pattern, func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(ctxKey{}).(*callInfo); ok {
			c.op = rt.op
			// The code that stores a change notes its audit entry with the
			// origin.
			if rt.writes && auditedWrite(rt.op) {
				r = r.WithContext(auditlog.WithOrigin(r.Context(), origin(r, c.token, rt.op)))
			}
		}
		rt.serve(w, r)
	})
}

func (s *AgentAPIService) ownRoutes() {
	h := func(pattern, op string, f http.HandlerFunc) {
		_, writes := contractapi.WriteOperations[op]
		s.handle(route{pattern, op, writes, f})
	}
	h("GET "+prefix+"/status", "getAgentStatus", s.getStatus)
	h("GET "+prefix+"/openapi.json", contractapi.OpOpenAPI, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(contractapi.OpenAPI)
	})
	ops := map[string]string{"/monitoring/now": "getMonitoringNow", "/monitoring/stream": "streamMonitoring", "/monitoring/series": "queryMetricSeries",
		"/monitoring/traffic/breakdown": "getTrafficBreakdown", "/monitoring/server": "getServerSnapshot", "/monitoring/catalogue": "getMetricCatalogue",
		"/monitoring/buckets": "listMetricBuckets"}
	monitoring.Routes(s.Monitor, func(pattern string, f http.HandlerFunc) {
		path := strings.TrimPrefix(strings.TrimPrefix(pattern, "GET "), prefix)
		h(pattern, ops[path], f)
	}, prefix)
	h("GET "+prefix+"/events", "listAgentEvents", s.listEvents)
	h("GET "+prefix+"/events/stream", "streamAgentEvents", s.streamEvents)
	h("GET "+prefix+"/events/{id}", "getAgentEvent", s.getEvent)
	h("GET "+prefix+"/incidents", "listAgentIncidents", s.listIncidents)
	h("GET "+prefix+"/incidents/{incident}", "getAgentIncident", s.getIncident)
	h("GET "+prefix+"/websites", "listWebsites", s.listWebsites)
	h("GET "+prefix+"/websites/{website}", "getWebsite", s.getWebsite)
	// v0.5 (FEAT-11): the request ring (409 requests_off without it).
	h("GET "+prefix+"/requests", "queryRequests", s.queryRequests)
	h("GET "+prefix+"/requests/context/{event_id}", "getRequestContext", s.getRequestContext)
	h("GET "+prefix+"/requests/bots", "getBotOverview", s.getBotOverview)
	h("GET "+prefix+"/rule-repositories", "listAgentRuleRepositories", s.listRepositories)
	h("GET "+prefix+"/rule-repositories/{repository}", "getAgentRuleRepository", s.getRepository)
	h("PATCH "+prefix+"/rule-repositories/{repository}", contractapi.OpUpdateRuleRepository, s.updateRepository)
	h("POST "+prefix+"/rule-repositories/{repository}/sync", contractapi.OpSyncRuleRepository, s.syncRepository)
	h("POST "+prefix+"/rule-repositories/{repository}/reset", contractapi.OpResetRuleRepository, s.resetRepository)
	h("GET "+prefix+"/rules/{repository}/{rule}", "getAgentRule", s.getRule)
	h("PATCH "+prefix+"/rules/{repository}/{rule}", contractapi.OpUpdateRule, s.updateRule)
	h("GET "+prefix+"/blocks", "listAgentBlocks", s.listBlocks)
	h("POST "+prefix+"/blocks", contractapi.OpCreateBlock, s.createBlock)
	h("POST "+prefix+"/incidents/{incident}/lift", contractapi.OpLiftBlock, s.liftBlock)
	h("GET "+prefix+"/exceptions", "listAgentExceptions", s.listExceptions)
	h("POST "+prefix+"/exceptions", contractapi.OpCreateException, s.createException)
	h("POST "+prefix+"/exceptions/{id}/remove", contractapi.OpRemoveException, s.removeException)
	h("GET "+prefix+"/requests/false-positives", "listAgentFalsePositiveHints", s.listHints)
	h("GET "+prefix+"/rules", "listAgentRules", s.listRules)
	h("POST "+prefix+"/rules/test", contractapi.OpTestRequest, s.testRequest)
	h("POST "+prefix+"/firewall/sync", contractapi.OpSyncFirewall, s.syncFirewall)
	h("GET "+prefix+"/audit", OpListAudit, s.listAudit)
}

// moduleRoutes adds the routes of the modules of this config.
func (s *AgentAPIService) moduleRoutes() {
	added := s.routesOfModules()
	for _, r := range added {
		s.handle(route{r.Method + " " + prefix + r.Path, r.Operation, r.Writes, moduleRoute(r)})
	}
	if !hasCrawlers(added) {
		s.handle(route{"GET " + prefix + "/crawlers", "getAgentCrawlers", false, s.noCrawlers})
		s.handle(route{"POST " + prefix + "/crawlers", contractapi.OpSetCrawlers, true, s.noCrawlers})
	}
}

func (s *AgentAPIService) routesOfModules() []agentapi.Route {
	var out []agentapi.Route
	for _, m := range modules.All[agentapi.HasRoutes](s.core) {
		out = append(out, m.AgentRoutes()...)
	}
	return out
}

// mayCall reports whether a token with scope may call a route of a module. A
// write without a scope is a mistake of the module: nobody may call it.
func mayCall(scope string, route agentapi.Route) bool {
	if route.Scope == "" {
		return route.Method == http.MethodGet && !route.Writes && contractapi.CanRead(scope)
	}
	return scope == route.Scope
}

// moduleRoute is the handler of a route of a module, for tokens of its scope.
func moduleRoute(route agentapi.Route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ci, _ := r.Context().Value(ctxKey{}).(*callInfo)
		if ci == nil || ci.token == nil || !mayCall(ci.token.Scope, route) {
			Problem(w, http.StatusForbidden, contractapi.CodeScopeRequired, route.NoScope)
			return
		}
		route.Handler(w, r)
	}
}

// maxWriteBody bounds the body of a rule write.
const maxWriteBody = 1 << 10

func requestsOff(w http.ResponseWriter, _ *http.Request) {
	Problem(w, http.StatusConflict, "requests_off", "The request ring (monitoring.requests) is not running on this gateway.")
}

// Handler returns the agent API handler for a listener on addr.
func (s *AgentAPIService) Handler(addr string) http.Handler {
	s.init()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, addr) })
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

func (s *AgentAPIService) serve(w http.ResponseWriter, r *http.Request, addr string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Header.Get("Origin") != "" || !hostOK(r.Host, addr) {
		Problem(w, http.StatusForbidden, "forbidden", "Requests from browsers or for another host are refused.")
		return
	}
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		Problem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return
	}
	isWrite := s.isWriteCall(r)
	// The request test posts a sample and changes nothing (FEAT-13): it is a read.
	isTest := r.Method == http.MethodPost && r.URL.Path == prefix+"/rules/test"
	if !isWrite && !isTest && r.Method != http.MethodGet {
		Problem(w, http.StatusForbidden, "forbidden", "The agent API only reads, except the writes of rule repositories and rules, single blocks, rule exceptions and the crawler policy.")
		return
	}
	tok, ok := s.authenticate(r)
	if !ok {
		s.refusedCall(r, nil, "")
		w.Header().Set("WWW-Authenticate", `Bearer realm="schild-agent"`)
		Problem(w, http.StatusUnauthorized, "unauthenticated", "Missing, unknown, expired or revoked token.")
		return
	}
	// A write answers scope_required itself, so a refusal is in the call log.
	if !isWrite && !contractapi.CanRead(tok.Scope) && !(tok.Scope == contractapi.ScopeExportRead && r.URL.Path == prefix+"/monitoring/buckets") {
		s.refusedCall(r, tok, "")
		Problem(w, http.StatusForbidden, "forbidden", "This token's scope does not allow this operation.")
		return
	}
	writeOp := ""
	if isWrite {
		writeOp = s.writes.op(r)
	}
	release, retry := s.admit(tok)
	if release == nil {
		s.refusedCall(r, tok, writeOp)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many requests for this token.")
		s.countRefused(tok.ID)
		return
	}
	defer release()
	// What one token may write into the audit log in an hour
	// (audit.TokenEntriesPerHour; blocks have their own bound).
	if isWrite && auditedWrite(writeOp) {
		if ok, retry := s.Audit.BudgetLeft(tok.ID); !ok {
			s.refusedCall(r, tok, writeOp)
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			Problem(w, http.StatusTooManyRequests, "change_budget", "This token wrote as many changes into the audit log as one token may in an hour.")
			s.logCall(store.AgentCall{TokenID: tok.ID, Time: s.now(), Op: writeOp, Status: http.StatusTooManyRequests})
			return
		}
	}
	ci := &callInfo{token: tok}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, ci))
	if strings.HasSuffix(r.URL.Path, "/monitoring/stream") || strings.HasSuffix(r.URL.Path, "/events/stream") {
		// The token's expiry ends the stream.
		ctx, cancel := context.WithTimeout(r.Context(), tok.Expires.Sub(s.now()))
		defer cancel()
		r = r.WithContext(ctx)
		go s.endWhenRevoked(ctx, cancel, r)
		cw := &countWriter{ResponseWriter: w, status: 200}
		s.mux.ServeHTTP(cw, r)
		s.logCall(store.AgentCall{TokenID: tok.ID, Time: s.now(), Op: ci.op, Status: cw.status, Bytes: cw.n})
		return
	}
	// Everything else is buffered so the 1 MiB cap holds.
	bw := &bufWriter{h: http.Header{}, status: 200}
	s.mux.ServeHTTP(bw, r)
	// A write the handler refused for the scope of its token.
	if isWrite && bw.status == http.StatusForbidden {
		s.refusedCall(r, tok, ci.op)
	}
	if bw.buf.Len() > contractapi.MaxBytes {
		bw = &bufWriter{h: http.Header{}}
		Problem(bw, http.StatusInternalServerError, "internal", "The answer would exceed 1 MiB; narrow the request.")
	}
	for k, v := range bw.h {
		w.Header()[k] = v
	}
	w.WriteHeader(bw.status)
	_, _ = w.Write(bw.buf.Bytes())
	s.logCall(store.AgentCall{TokenID: tok.ID, Time: s.now(), Op: ci.op, Status: bw.status, Rows: ci.rows, Bytes: int64(bw.buf.Len())})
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

func (s *AgentAPIService) authenticate(r *http.Request) (*store.AgentToken, bool) {
	a := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(a, "Bearer ")
	if !ok || !contractapi.ValidToken(tok) {
		return nil, false
	}
	h := contractapi.HashToken(tok)
	t, err := s.St.AgentTokenByHash(r.Context(), h)
	if err != nil || subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) != 1 || !t.Active(s.now()) {
		return nil, false
	}
	return t, true
}

// ---------------------------------------------------------------- limits

type tokenLimit struct {
	mu       sync.Mutex
	window   []time.Time
	inFlight int
}

// admit applies requests_per_minute and max_concurrent of the token; nil
// release means refused (retry after seconds).
func (s *AgentAPIService) admit(t *store.AgentToken) (release func(), retry int) {
	c := s.cfg().AgentAPI
	v, _ := s.limits.LoadOrStore(t.ID, &tokenLimit{})
	l := v.(*tokenLimit)
	now := s.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := 0
	for cut < len(l.window) && now.Sub(l.window[cut]) >= time.Minute {
		cut++
	}
	l.window = l.window[cut:]
	if len(l.window) >= c.RequestsPerMinute {
		wait := time.Minute - now.Sub(l.window[0])
		return nil, max(1, int(wait.Seconds()+0.999))
	}
	if l.inFlight >= c.MaxConcurrent {
		return nil, 1
	}
	l.window = append(l.window, now)
	l.inFlight++
	return func() {
		l.mu.Lock()
		l.inFlight--
		l.mu.Unlock()
	}, 0
}

// ---------------------------------------------------------------- call log

// countRefused aggregates a refused call (429) of a token: at most one
// call log row per token and minute, however many calls were refused.
func (s *AgentAPIService) countRefused(tokenID string) {
	m := s.now().Unix() / 60
	s.refused.mu.Lock()
	defer s.refused.mu.Unlock()
	if s.refused.n == nil {
		s.refused.n = map[refusedKey]int{}
	}
	s.refused.n[refusedKey{tokenID, m}]++
}

// takeRefused returns the aggregated refusals of finished minutes (all with
// all set) as call log rows.
func (s *AgentAPIService) takeRefused(all bool) []store.AgentCall {
	cur := s.now().Unix() / 60
	s.refused.mu.Lock()
	defer s.refused.mu.Unlock()
	var out []store.AgentCall
	for k, n := range s.refused.n {
		if !all && k.minute >= cur {
			continue
		}
		out = append(out, store.AgentCall{TokenID: k.token, Time: time.Unix(k.minute*60, 0).UTC(), Op: "rate_limited", Status: http.StatusTooManyRequests, Count: n})
		delete(s.refused.n, k)
	}
	return out
}

func (s *AgentAPIService) logCall(c store.AgentCall) {
	if c.Op == "" {
		c.Op = "unknown"
	}
	select {
	case s.calls <- c:
	default: // the log never blocks a call
	}
}

// Run writes the call log and prunes it (agent_api.log_days).
func (s *AgentAPIService) Run(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	var batch []store.AgentCall
	flush := func() {
		batch = append(batch, s.takeRefused(ctx.Err() != nil)...)
		if len(batch) == 0 {
			return
		}
		if err := s.St.LogAgentCalls(context.Background(), batch); err != nil {
			ratelog.Warn(s.log, "agent API call log", "err", err)
		}
		batch = batch[:0]
	}
	_ = s.St.PruneAgentCalls(ctx, s.now().Add(-time.Duration(s.cfg().AgentAPI.LogDays)*24*time.Hour))
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case c := <-s.calls:
					batch = append(batch, c)
				default:
					flush()
					return
				}
			}
		case c := <-s.calls:
			batch = append(batch, c)
			if len(batch) >= 100 {
				flush()
			}
		case <-t.C:
			flush()
		case <-prune.C:
			_ = s.St.PruneAgentCalls(ctx, s.now().Add(-time.Duration(s.cfg().AgentAPI.LogDays)*24*time.Hour))
		}
	}
}

// Flush writes queued call log entries (tests).
func (s *AgentAPIService) Flush(ctx context.Context) {
	var batch []store.AgentCall
	for {
		select {
		case c := <-s.calls:
			batch = append(batch, c)
		default:
			batch = append(batch, s.takeRefused(true)...)
			if len(batch) > 0 {
				_ = s.St.LogAgentCalls(ctx, batch)
			}
			return
		}
	}
}

// ---------------------------------------------------------------- status

type status struct {
	NodeName string                `json:"node_name"`
	Overview any                   `json:"overview"`
	Settings Settings              `json:"settings"`
	Token    contractapi.TokenInfo `json:"token"`
}

func (s *AgentAPIService) getStatus(w http.ResponseWriter, r *http.Request) {
	ci := r.Context().Value(ctxKey{}).(*callInfo)
	t := ci.token
	var overview any // null without the dashboard, whose page it is
	if s.pages != nil {
		overview = s.pages.OverviewPage(r.Context())
	}
	writeJSON(w, status{NodeName: s.cfg().NodeName, Overview: overview, Settings: s.settings(r.Context()),
		Token: contractapi.TokenInfo{ID: t.ID, Scope: t.Scope, Label: t.Label, ExpiresAt: ts(t.Expires)}})
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// siteParam reads the site filter (v0.5, FEAT-04): a website id of this
// gateway; anything else is 400 invalid.
func (s *AgentAPIService) siteParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	v := r.URL.Query().Get("site")
	if v == "" {
		return "", true
	}
	if s.Sites == nil || len(v) > 253 {
		invalid(w, "site", "unknown site")
		return "", false
	}
	if _, ok := s.Sites.View().Website(v); !ok {
		invalid(w, "site", "unknown site")
		return "", false
	}
	return v, true
}

func (s *AgentAPIService) listWebsites(w http.ResponseWriter, r *http.Request) {
	if s.pages == nil {
		Problem(w, http.StatusNotFound, "not_found", "No websites.")
		return
	}
	l := s.pages.WebsiteList(s.now())
	if c, ok := r.Context().Value(ctxKey{}).(*callInfo); ok {
		c.rows = len(l.Websites)
	}
	writeJSON(w, l)
}

func (s *AgentAPIService) getWebsite(w http.ResponseWriter, r *http.Request) {
	if s.pages == nil {
		Problem(w, http.StatusNotFound, "not_found", "No such website.")
		return
	}
	d, ok := s.pages.WebsiteDetail(r.Context(), r.PathValue("website"), s.now())
	if !ok {
		Problem(w, http.StatusNotFound, "not_found", "No such website.")
		return
	}
	writeJSON(w, d)
}

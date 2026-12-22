// Package impl serves the client dashboard API (/api/v0, contracts/api/
// client-dashboard.openapi.yaml) and the embedded dashboard UI on the
// dashboard port (default 127.0.0.1:8788, never on the proxy port).
//
// Security: login with an argon2id password (first password needs the
// one-time setup code from the server log, also from localhost),
// session cookie HttpOnly + SameSite=Strict (+ Secure whenever the browser
// came over HTTPS, FEAT-12), X-CSRF-Token on every change, Origin check, Host
// check against DNS rebinding (dashboard.allowed_hosts), login rate limit,
// strict CSP, no third-party requests. Full visitor IPs are shown here (E7);
// nothing in this API is ever sent anywhere.
package impl

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/firewall"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// Server is the dashboard.
type Server struct {
	St          *store.Store
	Gate        *gate.Gate
	Allow       AllowAPI
	Geo         *geo.DB
	Events      *eventlog.Log
	Config      func() *config.Site
	Apply       func(ctx context.Context, p SettingsPatch) (*config.Site, error)
	ReloadAllow func(ctx context.Context) error
	// AllowValidate and AllowExpiry are the allowlist's own input rules
	// (validate and TTL parsing), wired by internal/app.
	AllowValidate AllowValidate
	AllowExpiry   AllowExpiry
	// SetupCode is the first-run code printed to the server log; a reset
	// on the host (ResetAccess, LoadPendingSetup) replaces it by a hash.
	SetupCode string
	// Listen is listen.dashboard; its host passes the Host check (FEAT-12).
	Listen     string
	Version    string
	CRSVersion string
	Started    time.Time
	Log        *slog.Logger
	Now        func() time.Time
	UI         http.Handler
	// ScriptHashes are CSP hashes of inline scripts in the UI's index.html.
	ScriptHashes []string
	// ProxiesTooBroad: ingress.trusted_proxies is too broad, forwarding
	// headers are ignored (trusted_proxies_too_broad, FEAT-01).
	ProxiesTooBroad bool
	// ProxyMissing: a proxy in front is not trusted (trusted_proxies_missing,
	// FEAT-01); nil never.
	ProxyMissing func(time.Time) bool
	// SettingsDropped: settings stored by the dashboard did not fit
	// schild.yaml at start and are not applied (dashboard_settings_dropped,
	// FEAT-12); nil is false.
	SettingsDropped func() bool
	// Hosts is the v0.3 server check and agents (FEAT-16); nil without
	// host_check in schild.yaml (the Server section is then empty).
	Hosts *servercheck.Gateway
	// Repos are the rule repositories (ADR-0004), the same service as the agent
	// API's; nil answers 404.
	Repos *ruleset.Registry
	// ModuleRoutes are the operations of the modules (dashboard.HasRoutes).
	// TEMPORARY: the dashboard collects them itself once it is a module.
	ModuleRoutes func() []dashboard.Route
	// Routes is the declarative cluster route API (ClassRoutes).
	Routes RouteFuncs
	// HumanCheck is browser verification and Under Attack (ADR-0017 v1_cut).
	HumanCheck HumanCheckFuncs
	// Exceptions lists the rule exceptions in force (FEAT-02); nil: none.
	Exceptions func(ctx context.Context) []contractapi.RuleException
	// CreateException and RemoveException set and remove one in the dashboard
	// (ADR-0006); a refusal is an *ExceptionRefused. nil: not available.
	CreateException func(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error)
	// RemoveException with rules takes only those out (ADR-0006).
	RemoveException func(ctx context.Context, key string, rules []string) (bool, error)
	// Crawlers is crawler control of the websites (FEAT-07).
	Crawlers CrawlerFuncs
	// Behaviour is FEAT-05 (v0.4); nil disables the behaviour operations.
	Behaviour BehaviourAPI
	// BehaviourDefaults are the built-in defaults of the scenarios and
	// detectors, wired by internal/app.
	BehaviourDefaults BehaviourDefaults
	// ClientBlocks, on a node of a group, runs f with the incidents of the
	// blocks the node holds for the client of ip (its running block and the
	// block records of the group) and lets no block record of the group
	// arrive meanwhile: the release and the erasure of the address lift each
	// of them, and what f ends is ended with them in one step
	// (contracts/cluster.md, lifts). Nil on a single gateway.
	ClientBlocks func(ip netip.Addr, f func(incidents []string) error) error
	// IncidentBlocks is ClientBlocks for "Freigeben" of an incident: the
	// client is the one of the incident's block, not the address stored
	// with the incident, which retention shortens. stored is that address
	// when it is the whole one ("" when retention shortened it), used only
	// when no block of the incident is known.
	IncidentBlocks func(incident, stored string, f func(incidents []string) error) error
	// BlockClient, on a node of a group, is the client of the block record
	// the group holds of an incident.
	BlockClient func(incident string) (netip.Addr, bool)
	// LiftIncident, on a node of a group, ends the block of an incident as
	// Behaviour.LiftIncident does and starts the next block the group holds
	// of that client. Nil on a single gateway.
	LiftIncident func(incident string) bool
	// BlockHeld, on a node of a group, reports whether the group holds a
	// block record of the incident that is not lifted and not over. Nil on
	// a single gateway.
	BlockHeld func(incident string) bool
	// Erased is told an address this node erased (Art. 17), so a group of
	// gateways erases it on every node (ADR-0010); nil without a group. It
	// answers with the nodes the erasure reached, within the deadline of ctx
	// and its own.
	Erased func(ctx context.Context, ip netip.Addr, keepIncidents bool) *ErasureNodes
	// Group is the mode this gateway runs in and the state of its group
	// (getGroupStatus); nil: a single gateway without cluster.enabled.
	Group func() GroupStatus
	// MemberName is the name of this node in its group, "" outside one. The
	// dashboard shows it instead of node_name, which a deployment often
	// sets the same on every node.
	MemberName func() string
	// ClusterReasons are the baseline reasons that come from the group
	// (cluster_peers_unreachable, cluster_config_drift, cluster_clock_skew).
	ClusterReasons func() []string
	// BlockNode names the node of the group that decided a block; nil
	// without a group.
	BlockNode func(key BehaviourKey, incident string) (name string, self, ok bool)
	// AgentAPI and SetAgentAPI are the switch of the agent API (FEAT-13, ADR-0007). nil:
	// schild.yaml decides and nothing can be switched (tests, no listeners).
	AgentAPI    func(ctx context.Context) AgentAPIState
	SetAgentAPI func(ctx context.Context, enabled *bool, user string) (AgentAPIState, error)
	// FirewallState is what `schild firewall run` said in its last call
	// (FEAT-10); nil or ok false: no firewall has called.
	FirewallState func() (firewall.Report, bool)
	// OwnAddress and GeoOf serve createBlock (FEAT-10): an own address is never
	// blocked, the net class of a shared one needs a confirmation.
	OwnAddress     func(ip netip.Addr) bool
	GeoOf          func(ip netip.Addr) events.Geo
	ApplyBehaviour func(ctx context.Context, scenarios map[string]string, thresholds map[string]config.Thresholds, presetLimitModes map[string]string) (*config.Site, error)
	// CompileLimit compiles a rate limit for the dry run; nil: dry run is
	// unavailable.
	CompileLimit       func(config.RateLimit) (CompiledLimit, error)
	SetDashboardLimits func(ctx context.Context, limits []config.RateLimit) (*config.Site, error)
	DashboardLimits    func() []config.RateLimit
	InstalledAt        func(ctx context.Context) time.Time
	// ApplyDistributed switches FEAT-06 detectors (settings overlay).
	ApplyDistributed func(ctx context.Context, detectors map[string]string, thresholds map[string]config.DetectorThresholds) (*config.Site, error)
	// Monitor is FEAT-11 (v0.4 tag monitoring); nil answers 409 monitoring_off.
	Monitor *monitoring.Monitor
	// Requests is the request ring (FEAT-11); nil: off, 409 requests_off.
	Requests *reqring.Ring
	// Bots is the bot catalogue and verification (FEAT-07, FEAT-11); nil: none.
	Bots reqring.BotDirectory
	// fp caches the possible false positives per website (AlertItem).
	fp fpCache
	// Sites are the websites of this gateway (v0.5, FEAT-04).
	Sites *sites.Registry
	// Audit is the audit log (FEAT-16): every writing operation notes its
	// entry in the transaction of its change. Nil in tests of a part: the
	// change happens without an entry.
	Audit *auditlog.Log

	mu           sync.Mutex
	once         sync.Once
	reasonsSince map[string]time.Time
	// loginFails holds the password and setup code attempts per key (see
	// attempt): failed ones and the ones still being checked.
	loginFails map[string][]time.Time
	// hashes bounds the password checks running at once (maxHashes).
	hashes chan struct{}
	// streamCheck is the keep-alive interval of the event stream, which
	// also re-checks the session (0: 15 s; tests shorten it).
	streamCheck time.Duration
	// setupMu guards SetupCode after start and setupHash (SHA-256 of the
	// pending code of `schild dashboard reset-password`).
	setupMu   sync.Mutex
	setupHash []byte
}

const (
	cookieName = "schild_session"
	apiPrefix  = "/api/v0"
)

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Handler returns the dashboard handler (API, UI, health).
func (s *Server) Handler() http.Handler {
	s.once.Do(func() {
		s.reasonsSince = map[string]time.Time{}
		s.loginFails = map[string][]time.Time{}
		s.hashes = make(chan struct{}, maxHashes)
	})
	mux := http.NewServeMux()
	a := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.auth(h)) }
	mux.HandleFunc("GET "+apiPrefix+"/auth/session", s.getSession)
	mux.HandleFunc("POST "+apiPrefix+"/auth/setup", s.op("setupPassword", s.setup))
	mux.HandleFunc("POST "+apiPrefix+"/auth/login", s.op("login", s.login))
	a("POST "+apiPrefix+"/auth/logout", s.op("logout", s.logout))
	a("POST "+apiPrefix+"/auth/password", s.op("changePassword", s.changePassword))
	a("GET "+apiPrefix+"/overview", s.getOverview)
	a("GET "+apiPrefix+"/group", s.getGroupStatus)
	a("GET "+apiPrefix+"/events", s.listEvents)
	a("GET "+apiPrefix+"/events/stream", s.streamEvents)
	a("GET "+apiPrefix+"/events/{id}", s.getEvent)
	a("GET "+apiPrefix+"/incidents/{incident}", s.getIncident)
	a("POST "+apiPrefix+"/incidents/{incident}/export", s.op("exportIncident", s.exportIncident))
	a("POST "+apiPrefix+"/incidents/{incident}/unblock", s.op("unblockIncident", s.unblock))
	a("GET "+apiPrefix+"/rule-repositories", s.listRuleRepositories)
	a("GET "+apiPrefix+"/rule-repositories/{repository}", s.getRuleRepository)
	a("PATCH "+apiPrefix+"/rule-repositories/{repository}", s.op("updateRuleRepository", s.updateRuleRepository))
	a("PATCH "+apiPrefix+"/rule-repositories/{repository}/settings", s.op("updateRuleRepositorySettings", s.updateRuleRepositorySettings))
	a("POST "+apiPrefix+"/rule-repositories/{repository}/sync", s.op("syncRuleRepository", s.syncRuleRepository))
	a("POST "+apiPrefix+"/rule-repositories/{repository}/reset", s.op("resetRuleRepository", s.resetRuleRepository))
	a("GET "+apiPrefix+"/rule-exceptions", s.listRuleExceptions)
	a("POST "+apiPrefix+"/rule-exceptions", s.op("createRuleException", s.createRuleException))
	a("DELETE "+apiPrefix+"/rule-exceptions/{id}", s.op("removeRuleException", s.removeRuleException))
	a("DELETE "+apiPrefix+"/rule-exceptions/{id}/rules/{rule}", s.op("removeRuleExceptionRule", s.removeRuleExceptionRule))
	a("GET "+apiPrefix+"/rules", s.listRules)
	a("GET "+apiPrefix+"/rules/{repository}/{rule}", s.getRule)
	a("PATCH "+apiPrefix+"/rules/{repository}/{rule}", s.op("updateRule", s.updateRule))
	a("GET "+apiPrefix+"/allowlist", s.listAllow)
	a("POST "+apiPrefix+"/allowlist", s.op("addAllowlistEntry", s.addAllow))
	a("GET "+apiPrefix+"/allowlist/mine", s.getMine)
	a("POST "+apiPrefix+"/allowlist/mine", s.op("allowMyIP", s.allowMine))
	a("DELETE "+apiPrefix+"/allowlist/{id}", s.op("deleteAllowlistEntry", s.deleteAllow))
	a("GET "+apiPrefix+"/settings", s.getSettings)
	a("PATCH "+apiPrefix+"/settings", s.op("updateSettings", s.patchSettings))
	a("GET "+apiPrefix+"/privacy/search", s.privacySearch)
	a("POST "+apiPrefix+"/privacy/export", s.op("privacyExport", s.privacyExport))
	a("POST "+apiPrefix+"/privacy/delete", s.op("privacyDelete", s.privacyDelete))
	a("GET "+apiPrefix+"/audit", s.listAudit)
	s.hostRoutes(a)
	s.behaviourRoutes(a)
	s.distributedRoutes(a)
	s.Monitor.Routes(func(pattern string, h http.HandlerFunc) {
		if strings.HasSuffix(pattern, "/monitoring/stream") {
			h = s.whileSession(h)
		}
		a(pattern, h)
	}, apiPrefix)
	s.websiteRoutes(a)
	s.routeEndpoints(a)
	s.moduleRoutes(a)
	mux.HandleFunc(apiPrefix+"/", func(w http.ResponseWriter, r *http.Request) {
		problem(w, http.StatusNotFound, "not_found", "Diese Schnittstelle gibt es nicht.", nil)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.Gate != nil && !s.Gate.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "not ready\n")
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	if s.UI != nil {
		mux.Handle("/", s.UI)
	}
	return s.secure(s.checkHost(mux))
}

func (s *Server) secure(next http.Handler) http.Handler {
	scripts := "'self'"
	for _, h := range s.ScriptHashes {
		scripts += " " + h
	}
	csp := "default-src 'self'; script-src " + scripts + "; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
		"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		if strings.HasPrefix(r.URL.Path, apiPrefix) {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

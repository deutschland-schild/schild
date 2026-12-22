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
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/webui"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// DashboardService is the dashboard of one config: its API, its pages and its
// listener. With dashboard.enabled false it does not listen, and still answers what
// the agent API and the integration API ask of it (modules.Pages).
type DashboardService struct {
	// dependencies
	core modules.SchildCore
	modules.ForDashboard
	St     *store.Store
	Events *eventlog.Log
	Config func() *config.Site
	Log    *slog.Logger
	// Audit is the audit log (FEAT-16): every writing operation notes its
	// entry in the transaction of its change. Nil in tests of a part: the
	// change happens without an entry.
	Audit *auditlog.Log
	// Sites are the websites of this gateway (v0.5, FEAT-04).
	Sites   *sites.Registry
	Started time.Time
	// Listen is listen.dashboard; its host passes the Host check (FEAT-12).
	Listen string
	// Now is the clock of the tests, nil: time.Now.
	Now func() time.Time

	// instantiated
	listener *dashboardListener // nil: the dashboard does not listen
	// Of other modules, taken by findModules. Each is nil in a build without the
	// module: Monitor and Requests with monitoring off as well.
	find sync.Once
	// Monitor is FEAT-11 (v0.4 tag monitoring); nil answers 409 monitoring_off.
	Monitor monitoring.Monitor
	// Requests is the request ring (FEAT-11); nil: off, 409 requests_off.
	Requests reqring.Requests
	// Repos are the rule repositories (ADR-0004); nil answers 404.
	Repos modules.RuleRepositories
	bots  modules.Bots
	geo   modules.Geo
	// GeoOf looks up an address for createBlock (FEAT-10): the net class of a
	// shared one needs a confirmation.
	GeoOf func(ip netip.Addr) events.Geo
	// streamCheck is the keep-alive interval of the event stream, which
	// also re-checks the session (0: 15 s; tests shorten it).
	streamCheck time.Duration

	// state
	*DashboardState
	// fp caches the possible false positives per website (AlertItem).
	fp       fpCache
	stopOnce sync.Once
	stopping chan struct{} // closed by EndCalls or Stop
}

// NewDashboardService makes the dashboard of a config and binds its address, so
// that an address it cannot have refuses the config. It counts on in st, which a
// reload hands from one config to the next.
func NewDashboardService(c modules.SchildCore, st *DashboardState) (*DashboardService, error) {
	s := &DashboardService{core: c, ForDashboard: c.ForDashboard(), St: c.Store, Events: c.Events, Config: c.Config, Log: c.Log,
		Audit: c.Audit, Sites: c.Sites, Started: c.Started, Listen: c.Config().Listen.Dashboard,
		DashboardState: st, stopping: make(chan struct{})}
	s.GeoOf = s.geoOf
	if *c.Config().Dashboard.Enabled && c.Listen != nil {
		var err error
		if s.listener, err = listenDashboard(c.Listen, s.Listen, c.Config().Dashboard.TLS, c.Log); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// findModules takes what the dashboard shows of other modules, when all modules
// of the config are there.
func (s *DashboardService) findModules() {
	s.find.Do(func() {
		if s.core.Services == nil {
			return // tests of a part
		}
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
		if m, ok, _ := modules.Find[modules.Rules](s.core); ok {
			s.Repos = m
		}
		s.bots, _, _ = modules.Find[modules.Bots](s.core)
		s.geo, _, _ = modules.Find[modules.Geo](s.core)
	})
}

func (s *DashboardService) geoOf(ip netip.Addr) events.Geo {
	s.findModules()
	g := modules.UnknownGeo
	if s.geo != nil {
		g = s.geo.Lookup(ip)
	}
	return events.Geo{Country: g.Country, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
}

const (
	cookieName = "schild_session"
	apiPrefix  = "/api/v0"
)

func (s *DashboardService) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Handler returns the dashboard handler (API, UI, health).
func (s *DashboardService) Handler() http.Handler {
	s.findModules()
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
	a("GET "+apiPrefix+"/settings", s.getSettings)
	a("PATCH "+apiPrefix+"/settings", s.op("updateSettings", s.patchSettings))
	a("GET "+apiPrefix+"/privacy/search", s.privacySearch)
	a("POST "+apiPrefix+"/privacy/export", s.op("privacyExport", s.privacyExport))
	a("POST "+apiPrefix+"/privacy/delete", s.op("privacyDelete", s.privacyDelete))
	a("GET "+apiPrefix+"/audit", s.listAudit)
	s.behaviourRoutes(a)
	s.distributedRoutes(a)
	monitoring.Routes(s.Monitor, func(pattern string, h http.HandlerFunc) {
		if strings.HasSuffix(pattern, "/monitoring/stream") {
			h = s.whileSession(h)
		}
		a(pattern, h)
	}, apiPrefix)
	s.websiteRoutes(a)
	s.moduleRoutes(a)
	mux.HandleFunc(apiPrefix+"/", func(w http.ResponseWriter, r *http.Request) {
		problem(w, http.StatusNotFound, "not_found", "Diese Schnittstelle gibt es nicht.", nil)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !s.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "not ready\n")
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.Handle("/", webui.Handler())
	return s.secure(s.checkHost(mux))
}

func (s *DashboardService) secure(next http.Handler) http.Handler {
	scripts := "'self'"
	for _, h := range webui.InlineScriptHashes() {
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

var (
	_ modules.SchildService = (*DashboardService)(nil)
	_ modules.Pages         = (*DashboardService)(nil)
	_ modules.AnswersCalls  = (*DashboardService)(nil)
)

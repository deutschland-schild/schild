package impl

import (
	"io"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/webui"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

const (
	cookieName = "schild_session"
	apiPrefix  = "/api/v0"
)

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

// moduleRoutes registers the operations the modules bring.
func (s *DashboardService) moduleRoutes(a func(string, http.HandlerFunc)) {
	for _, m := range modules.All[dashboard.HasRoutes](s.core) {
		for _, rt := range m.DashboardRoutes() {
			h := s.moduleRoute(rt)
			if unsafeMethod(rt.Method) {
				h = s.op(rt.Operation, h)
			}
			a(rt.Method+" "+apiPrefix+rt.Path, h)
		}
	}
}

func (s *DashboardService) moduleRoute(rt dashboard.Route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var c dashboard.Call
		if strings.Contains(rt.Path, "{website}") {
			ws, ok := s.website(w, r)
			if !ok {
				return
			}
			c.Website = ws
		}
		if se := sessionOf(r); se != nil {
			c.User = se.User
		}
		c.IP, c.Attribution = s.caller(r)
		rt.Handler(w, r, c)
	}
}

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

const apiPrefix = "/api/v0"

// Handler has the API, the pages and the health checks. Of the API only the session, the
// setup and the login answer without a session.
func (s *DashboardService) Handler() http.Handler {
	s.findModules()
	mux := http.NewServeMux()
	withSession := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.requireSession(h)) }
	mux.HandleFunc("GET "+apiPrefix+"/auth/session", s.getSession)
	mux.HandleFunc("POST "+apiPrefix+"/auth/setup", s.asOperation("setupPassword", s.setup))
	mux.HandleFunc("POST "+apiPrefix+"/auth/login", s.asOperation("login", s.login))
	withSession("POST "+apiPrefix+"/auth/logout", s.asOperation("logout", s.logout))
	withSession("POST "+apiPrefix+"/auth/password", s.asOperation("changePassword", s.changePassword))
	withSession("GET "+apiPrefix+"/overview", s.getOverview)
	withSession("GET "+apiPrefix+"/group", s.getGroupStatus)
	withSession("GET "+apiPrefix+"/events", s.listEvents)
	withSession("GET "+apiPrefix+"/events/stream", s.streamEvents)
	withSession("GET "+apiPrefix+"/events/{id}", s.getEvent)
	withSession("GET "+apiPrefix+"/incidents/{incident}", s.getIncident)
	withSession("POST "+apiPrefix+"/incidents/{incident}/export", s.asOperation("exportIncident", s.exportIncident))
	withSession("POST "+apiPrefix+"/incidents/{incident}/unblock", s.asOperation("unblockIncident", s.unblock))
	withSession("GET "+apiPrefix+"/rule-repositories", s.listRuleRepositories)
	withSession("GET "+apiPrefix+"/rule-repositories/{repository}", s.getRuleRepository)
	withSession("PATCH "+apiPrefix+"/rule-repositories/{repository}", s.asOperation("updateRuleRepository", s.updateRuleRepository))
	withSession("PATCH "+apiPrefix+"/rule-repositories/{repository}/settings", s.asOperation("updateRuleRepositorySettings", s.updateRuleRepositorySettings))
	withSession("POST "+apiPrefix+"/rule-repositories/{repository}/sync", s.asOperation("syncRuleRepository", s.syncRuleRepository))
	withSession("POST "+apiPrefix+"/rule-repositories/{repository}/reset", s.asOperation("resetRuleRepository", s.resetRuleRepository))
	withSession("GET "+apiPrefix+"/rule-exceptions", s.listRuleExceptions)
	withSession("POST "+apiPrefix+"/rule-exceptions", s.asOperation("createRuleException", s.createRuleException))
	withSession("DELETE "+apiPrefix+"/rule-exceptions/{id}", s.asOperation("removeRuleException", s.removeRuleException))
	withSession("DELETE "+apiPrefix+"/rule-exceptions/{id}/rules/{rule}", s.asOperation("removeRuleExceptionRule", s.removeRuleExceptionRule))
	withSession("GET "+apiPrefix+"/rules", s.listRules)
	withSession("GET "+apiPrefix+"/rules/{repository}/{rule}", s.getRule)
	withSession("PATCH "+apiPrefix+"/rules/{repository}/{rule}", s.asOperation("updateRule", s.updateRule))
	withSession("GET "+apiPrefix+"/settings", s.getSettings)
	withSession("PATCH "+apiPrefix+"/settings", s.asOperation("updateSettings", s.patchSettings))
	withSession("GET "+apiPrefix+"/privacy/search", s.privacySearch)
	withSession("POST "+apiPrefix+"/privacy/export", s.asOperation("privacyExport", s.privacyExport))
	withSession("POST "+apiPrefix+"/privacy/delete", s.asOperation("privacyDelete", s.privacyDelete))
	withSession("GET "+apiPrefix+"/audit", s.listAudit)
	s.behaviourRoutes(withSession)
	s.distributedRoutes(withSession)
	monitoring.Routes(s.monitor, func(pattern string, h http.HandlerFunc) {
		if strings.HasSuffix(pattern, "/monitoring/stream") {
			h = s.whileSession(h)
		}
		withSession(pattern, h)
	}, apiPrefix)
	s.websiteRoutes(withSession)
	s.moduleRoutes(withSession)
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
	return s.withSecurityHeaders(s.checkHost(mux))
}

func (s *DashboardService) withSecurityHeaders(next http.Handler) http.Handler {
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

// moduleRoutes adds the operations of the other modules (dashboard.ProvidesDashboardEndpoints).
func (s *DashboardService) moduleRoutes(handle func(string, http.HandlerFunc)) {
	for _, module := range modules.All[dashboard.ProvidesDashboardEndpoints](s.core.Services()) {
		for _, route := range module.DashboardEndpoints() {
			h := s.moduleRoute(route)
			if unsafeMethod(route.Method) {
				h = s.asOperation(route.Operation, h)
			}
			handle(route.Method+" "+apiPrefix+route.Path, h)
		}
	}
}

func (s *DashboardService) moduleRoute(route dashboard.Endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var call dashboard.Call
		if strings.Contains(route.Path, "{website}") {
			website, ok := s.website(w, r)
			if !ok {
				return
			}
			call.Website = website
		}
		if session := sessionOf(r); session != nil {
			call.User = session.User
		}
		call.IP, call.Attribution = s.caller(r)
		route.Handler(w, r, call)
	}
}

package impl

import (
	"net/http"
	"slices"
	"strings"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// route is one operation of this API, its own or that of a module.
type route struct {
	pattern, operation string
	// writes: see agentapi.Endpoint.
	writes bool
	serve  http.HandlerFunc
}

func (s *AgentAPIService) addRoute(added route) {
	if added.writes {
		s.writes.add(added)
	}
	s.mux.HandleFunc(added.pattern, func(w http.ResponseWriter, r *http.Request) {
		if call, ok := r.Context().Value(agentCallKey{}).(*agentCall); ok {
			call.operation = added.operation
			// The code that stores a change notes its audit entry with the
			// origin.
			if added.writes && auditedWrite(added.operation) {
				r = r.WithContext(auditlog.WithOrigin(r.Context(), originOf(r, call.token, added.operation)))
			}
		}
		added.serve(w, r)
	})
}

func (s *AgentAPIService) addOwnRoutes() {
	h := func(pattern, op string, f http.HandlerFunc) {
		_, writes := contractapi.WriteOperations[op]
		s.addRoute(route{pattern, op, writes, f})
	}
	h("GET "+prefix+"/status", "getAgentStatus", s.getStatus)
	h("GET "+prefix+"/openapi.json", contractapi.OpOpenAPI, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(contractapi.OpenAPI)
	})
	ops := map[string]string{"/monitoring/now": "getMonitoringNow", "/monitoring/stream": "streamMonitoring", "/monitoring/series": "queryMetricSeries",
		"/monitoring/traffic/breakdown": "getTrafficBreakdown", "/monitoring/server": "getServerSnapshot", "/monitoring/catalogue": "getMetricCatalogue",
		"/monitoring/buckets": "listMetricBuckets"}
	monitoring.Routes(s.monitor, func(pattern string, f http.HandlerFunc) {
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
	h("GET "+prefix+"/audit", opListAudit, s.listAudit)
}

func (s *AgentAPIService) addModuleRoutes() {
	added := s.routesOfModules()
	for _, r := range added {
		s.addRoute(route{r.Method + " " + prefix + r.Path, r.Operation, r.Writes, moduleRoute(r)})
	}
	if !hasCrawlers(added) {
		s.addRoute(route{"GET " + prefix + "/crawlers", "getAgentCrawlers", false, s.noCrawlers})
		s.addRoute(route{"POST " + prefix + "/crawlers", contractapi.OpSetCrawlers, true, s.noCrawlers})
	}
}

func (s *AgentAPIService) routesOfModules() []agentapi.Endpoint {
	var out []agentapi.Endpoint
	for _, m := range modules.All[agentapi.ProvidesAgentEndpoints](s.core.Services()) {
		out = append(out, m.AgentEndpoints()...)
	}
	return out
}

// mayCall reports whether a token with scope may call a route of a module. A
// write without a scope is a mistake of the module: nobody may call it.
func mayCall(scope string, route agentapi.Endpoint) bool {
	if route.Scope == "" {
		return route.Method == http.MethodGet && !route.Writes && contractapi.CanRead(scope)
	}
	return scope == route.Scope
}

// moduleRoute is the handler of a route of a module, for tokens of its scope.
func moduleRoute(route agentapi.Endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
		if call == nil || call.token == nil || !mayCall(call.token.Scope, route) {
			writeProblem(w, http.StatusForbidden, contractapi.CodeScopeRequired, route.NoScope)
			return
		}
		route.Handler(w, r)
	}
}

// Crawler control (FEAT-07) is the module schild.crawlers. A build without it
// still answers the two operations, so that an agent can tell a gateway
// without crawler control from a call it may not make.

func hasCrawlers(routes []agentapi.Endpoint) bool {
	return slices.ContainsFunc(routes, func(r agentapi.Endpoint) bool { return r.Path == "/crawlers" })
}

func (s *AgentAPIService) noCrawlers(w http.ResponseWriter, r *http.Request) {
	call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
	if r.Method != http.MethodGet && (call == nil || !contractapi.AllowsWrite(call.token.Scope, contractapi.OpSetCrawlers)) {
		writeProblem(w, http.StatusForbidden, contractapi.CodeScopeRequired, "This token may not change the crawler policy. Create one on the host: schild token add --scope crawlers:write --expires 90d --label NAME")
		return
	}
	writeProblem(w, http.StatusNotFound, "not_found", "Crawler control is not available on this gateway.")
}

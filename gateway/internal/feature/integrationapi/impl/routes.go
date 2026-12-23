package impl

import (
	"net/http"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// operation is a route and what it needs to know about its caller.
type operation struct {
	id string
	// calledBy is byKey, bySession or byAny.
	calledBy string
	// capability the session needs; "" for none.
	capability string
	// anyOf: the session needs at least one of these capabilities.
	anyOf []string
	write bool
	// change is the audit action of an operation a module brings.
	change string
}

// Who may call an operation.
const (
	byKey     = "key"
	bySession = "session"
	byAny     = "any"
)

// Operation ids, as in the OpenAPI document.
const (
	OpOpenAPI          = "getOpenAPI"
	OpOpenSession      = "openSession"
	OpListWebsites     = "listWebsites"
	OpGetSession       = "getSession"
	OpEndSession       = "endSession"
	OpGetWebsite       = "getWebsite"
	OpGetReport        = "getReport"
	OpGetBreakdown     = "getBreakdown"
	OpGetRealtime      = "getRealtime"
	OpListEvents       = "listEvents"
	OpGetEvent         = "getEvent"
	OpSuggestException = "suggestException"
	OpListExceptions   = "listExceptions"
	OpCreateException  = "createException"
	OpRemoveException  = "removeException"
	OpListBlocks       = "listBlocks"
	OpCreateBlock      = "createBlock"
	OpRemoveBlock      = "removeBlock"
	OpReleaseBlock     = "releaseBlock"
	OpListChanges      = "listChanges"
)

// auditActionOfWrite is the audit action of the write operations of this package.
var auditActionOfWrite = map[string]string{
	OpCreateException: "rule_exception.set",
	OpRemoveException: "rule_exception.remove",
	OpCreateBlock:     "block.set",
	OpRemoveBlock:     "block.lift",
	OpReleaseBlock:    "block.lift",
}

// Operations lists the operations the server serves: pattern -> id, the
// capability it needs and who calls it (tests against the OpenAPI document).
func (s *IntegrationAPIService) Operations() map[string][3]string {
	s.prepareRoutes()
	out := map[string][3]string{}
	for p, o := range s.operations {
		out[p] = [3]string{o.id, o.capability, o.calledBy}
	}
	return out
}

// mountRoutes registers every operation of the API and notes its guard in
// operations, so that serveCall can check it before a handler runs.
func (s *IntegrationAPIService) mountRoutes(mux *http.ServeMux) {
	h := func(pattern string, op operation, f http.HandlerFunc) {
		s.operations[pattern] = op
		mux.HandleFunc(pattern, f)
	}
	s.mountDocument(mux, h)
	s.mountSessionRoutes(h)
	s.mountReadRoutes(h)
	s.mountControlRoutes(h)
	s.mountChangeRoutes(h)
	s.mountModuleRoutes(h)
}

// mountDocument serves the OpenAPI document itself.
func (s *IntegrationAPIService) mountDocument(mux *http.ServeMux, h func(string, operation, http.HandlerFunc)) {
	h("GET "+prefix+"/openapi.json", operation{id: OpOpenAPI, calledBy: byAny}, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(contract.OpenAPI)
	})
}

// mountSessionRoutes opens, reads and ends a session and lists the websites
// a portal key holds.
func (s *IntegrationAPIService) mountSessionRoutes(h func(string, operation, http.HandlerFunc)) {
	h("POST "+prefix+"/sessions", operation{id: OpOpenSession, calledBy: byKey}, s.openSession)
	h("GET "+prefix+"/websites", operation{id: OpListWebsites, calledBy: byKey}, s.listWebsites)
	h("GET "+prefix+"/session", operation{id: OpGetSession, calledBy: bySession}, s.getSession)
	h("DELETE "+prefix+"/session", operation{id: OpEndSession, calledBy: bySession}, s.endSession)
	h("GET "+prefix+"/website", operation{id: OpGetWebsite, calledBy: bySession}, s.getWebsite)
}

// mountReadRoutes serves the traffic and event reads of one website.
func (s *IntegrationAPIService) mountReadRoutes(h func(string, operation, http.HandlerFunc)) {
	h("GET "+prefix+"/report", operation{id: OpGetReport, calledBy: bySession, capability: contract.CapTrafficRead}, s.getReport)
	h("GET "+prefix+"/breakdown", operation{id: OpGetBreakdown, calledBy: bySession, capability: contract.CapTrafficRead}, s.getBreakdown)
	h("GET "+prefix+"/realtime", operation{id: OpGetRealtime, calledBy: bySession, capability: contract.CapTrafficRead}, s.getRealtime)
	h("GET "+prefix+"/events", operation{id: OpListEvents, calledBy: bySession, capability: contract.CapEventsRead}, s.listEvents)
	h("GET "+prefix+"/events/{event}", operation{id: OpGetEvent, calledBy: bySession, capability: contract.CapEventsRead}, s.getEvent)
	h("GET "+prefix+"/events/{event}/exception", operation{id: OpSuggestException, calledBy: bySession, capability: contract.CapEventsRead}, s.suggestException)
}

// mountControlRoutes serves the rule exceptions and blocks of one website.
func (s *IntegrationAPIService) mountControlRoutes(h func(string, operation, http.HandlerFunc)) {
	h("GET "+prefix+"/exceptions", operation{id: OpListExceptions, calledBy: bySession, capability: contract.CapExceptionsWrite}, s.listExceptions)
	h("POST "+prefix+"/exceptions", operation{id: OpCreateException, calledBy: bySession, capability: contract.CapExceptionsWrite, write: true}, s.createException)
	h("POST "+prefix+"/exceptions/{id}/remove", operation{id: OpRemoveException, calledBy: bySession, capability: contract.CapExceptionsWrite, write: true}, s.removeException)
	h("GET "+prefix+"/blocks", operation{id: OpListBlocks, calledBy: bySession, anyOf: []string{contract.CapBlocksWrite, contract.CapBlocksRelease}}, s.listBlocks)
	h("POST "+prefix+"/blocks", operation{id: OpCreateBlock, calledBy: bySession, capability: contract.CapBlocksWrite, write: true}, s.createBlock)
	h("DELETE "+prefix+"/blocks/{id}", operation{id: OpRemoveBlock, calledBy: bySession, capability: contract.CapBlocksWrite, write: true}, s.removeBlock)
	h("POST "+prefix+"/blocks/{incident}/release", operation{id: OpReleaseBlock, calledBy: bySession, capability: contract.CapBlocksRelease, write: true}, s.releaseBlock)
}

// mountChangeRoutes registers the change list, which a session of any
// write-side capability may read.
func (s *IntegrationAPIService) mountChangeRoutes(h func(string, operation, http.HandlerFunc)) {
	h("GET "+prefix+"/changes", operation{id: OpListChanges, calledBy: bySession, anyOf: []string{contract.CapExceptionsWrite, contract.CapAllowlistWrite, contract.CapBlocksWrite, contract.CapBlocksRelease, contract.CapAccessWrite}}, s.listChanges)
}

// mountModuleRoutes registers the operations the modules bring.
func (s *IntegrationAPIService) mountModuleRoutes(h func(string, operation, http.HandlerFunc)) {
	for _, m := range modules.All[integrationapi.ProvidesIntegrationEndpoints](s.core.Services()) {
		for _, rt := range m.IntegrationEndpoints() {
			op := operation{id: rt.Operation, calledBy: bySession, capability: rt.Capability, write: rt.Change != "", change: rt.Change}
			h(rt.Method+" "+prefix+rt.Path, op, func(w http.ResponseWriter, r *http.Request) {
				c, key := callerOf(r).session, callerOf(r).key
				rt.Handler(w, r, integrationapi.Call{Website: c.Website, Actor: c.Actor, KeyID: key.ID, KeyLabel: key.Label, CountChange: func() bool { return s.countChange(w, r) }})
			})
		}
	}
}

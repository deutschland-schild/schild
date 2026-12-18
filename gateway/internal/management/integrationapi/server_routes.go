package integrationapi

import (
	"context"
	"net/http"

	contract "github.com/deutschland-schild/schild/contract/integration"
)

// init builds the route table on first use: the session, read, control and
// change routes of the OpenAPI document, each with what it needs to know
// about its caller.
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
		s.mountRoutes(mux)
		s.mux = mux
	})
}

// mountRoutes registers every operation of the API and notes its guard in
// s.ops (pattern -> operation), so serve can check it before a handler runs.
func (s *Server) mountRoutes(mux *http.ServeMux) {
	h := func(pattern string, op operation, f http.HandlerFunc) {
		s.ops[pattern] = op
		mux.HandleFunc(pattern, f)
	}
	s.mountDocument(mux, h)
	s.mountSessionRoutes(h)
	s.mountReadRoutes(h)
	s.mountControlRoutes(h)
	s.mountChangeRoutes(h)
}

// mountDocument serves the OpenAPI document itself.
func (s *Server) mountDocument(mux *http.ServeMux, h func(string, operation, http.HandlerFunc)) {
	h("GET "+prefix+"/openapi.json", operation{id: OpOpenAPI, by: byAny}, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(contract.OpenAPI)
	})
}

// mountSessionRoutes opens, reads and ends a session and lists the websites
// a portal key holds.
func (s *Server) mountSessionRoutes(h func(string, operation, http.HandlerFunc)) {
	h("POST "+prefix+"/sessions", operation{id: OpOpenSession, by: byKey}, s.openSession)
	h("GET "+prefix+"/websites", operation{id: OpListWebsites, by: byKey}, s.listWebsites)
	h("GET "+prefix+"/session", operation{id: OpGetSession, by: bySession}, s.getSession)
	h("DELETE "+prefix+"/session", operation{id: OpEndSession, by: bySession}, s.endSession)
	h("GET "+prefix+"/website", operation{id: OpGetWebsite, by: bySession}, s.getWebsite)
}

// mountReadRoutes serves the traffic and event reads of one website.
func (s *Server) mountReadRoutes(h func(string, operation, http.HandlerFunc)) {
	h("GET "+prefix+"/report", operation{id: OpGetReport, by: bySession, capability: contract.CapTrafficRead}, s.getReport)
	h("GET "+prefix+"/breakdown", operation{id: OpGetBreakdown, by: bySession, capability: contract.CapTrafficRead}, s.getBreakdown)
	h("GET "+prefix+"/realtime", operation{id: OpGetRealtime, by: bySession, capability: contract.CapTrafficRead}, s.getRealtime)
	h("GET "+prefix+"/events", operation{id: OpListEvents, by: bySession, capability: contract.CapEventsRead}, s.listEvents)
	h("GET "+prefix+"/events/{event}", operation{id: OpGetEvent, by: bySession, capability: contract.CapEventsRead}, s.getEvent)
	h("GET "+prefix+"/events/{event}/exception", operation{id: OpSuggestException, by: bySession, capability: contract.CapEventsRead}, s.suggestException)
}

// mountControlRoutes serves the rule exceptions, own IPs, blocks, access
// protection and maintenance mode of one website.
func (s *Server) mountControlRoutes(h func(string, operation, http.HandlerFunc)) {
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
}

// mountChangeRoutes registers the change list, which a session of any
// write-side capability may read.
func (s *Server) mountChangeRoutes(h func(string, operation, http.HandlerFunc)) {
	h("GET "+prefix+"/changes", operation{id: OpListChanges, by: bySession, anyOf: []string{contract.CapExceptionsWrite, contract.CapAllowlistWrite, contract.CapBlocksWrite, contract.CapBlocksRelease, contract.CapAccessWrite}}, s.listChanges)
}

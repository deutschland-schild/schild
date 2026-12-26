package internal

import (
	"net/http"
)

func (s *AgentAPIService) listWebsites(w http.ResponseWriter, r *http.Request) {
	if s.pages == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No websites.")
		return
	}
	list := s.pages.WebsiteList(s.now())
	if call, ok := r.Context().Value(agentCallKey{}).(*agentCall); ok {
		call.rows = len(list.Websites)
	}
	writeJSON(w, list)
}

func (s *AgentAPIService) getWebsite(w http.ResponseWriter, r *http.Request) {
	if s.pages == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No such website.")
		return
	}
	detail, ok := s.pages.WebsiteDetail(r.Context(), r.PathValue("website"), s.now())
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", "No such website.")
		return
	}
	writeJSON(w, detail)
}

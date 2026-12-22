package impl

import (
	"net/http"
	"slices"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Crawler control (FEAT-07) is the module schild.crawlers. A build without it
// still answers the two operations, so that an agent can tell a gateway
// without crawler control from a call it may not make.

func hasCrawlers(routes []modules.AgentRoute) bool {
	return slices.ContainsFunc(routes, func(r modules.AgentRoute) bool { return r.Path == "/crawlers" })
}

func (s *AgentAPIService) noCrawlers(w http.ResponseWriter, r *http.Request) {
	ci, _ := r.Context().Value(ctxKey{}).(*callInfo)
	if r.Method != http.MethodGet && (ci == nil || !contractapi.AllowsWrite(ci.token.Scope, contractapi.OpSetCrawlers)) {
		Problem(w, http.StatusForbidden, contractapi.CodeScopeRequired, "This token may not change the crawler policy. Create one on the host: schild token add --scope crawlers:write --expires 90d --label NAME")
		return
	}
	Problem(w, http.StatusNotFound, "not_found", "Crawler control is not available on this gateway.")
}

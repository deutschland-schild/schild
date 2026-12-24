package gate

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// answered sends the answer of a stage that answers the request itself, and reports
// whether it did. Like a rate limit such an answer is no incident and its event is
// sampled.
func (g *Gate) answered(w http.ResponseWriter, r *http.Request, ri *reqInfo, result hot_path.StageResult) bool {
	if result.Outcome != hot_path.Answered {
		return false
	}
	ri.stopped = true
	outcome := decide.Passed
	if !result.Endpoint {
		outcome = decide.Blocked
		g.drain(w, r, ri)
	}
	ri.incident = result.Incident
	ri.status = result.Write(w, r)
	ri.decision = decide.Output{Outcome: outcome, Status: ri.status, Sources: result.Sources}
	g.finish(r, ri)
	return true
}

// guardRequest is what the gate tells a module without a stage of a request.
func (g *Gate) guardRequest(ri *reqInfo) modules.GuardRequest {
	return modules.GuardRequest{Website: ri.facts.Website, Client: ri.facts.Client, Own: ri.facts.FromOwnAddress(), Time: ri.facts.Start}
}

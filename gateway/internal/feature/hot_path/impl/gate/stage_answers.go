package gate

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// answered sends the answer of a stage that answers the request itself, and reports
// whether it did. Like a rate limit such an answer is no incident and its event is
// sampled.
func (g *Gate) answered(w http.ResponseWriter, r *http.Request, state *requestState, result hot_path.StageResult) bool {
	if result.Outcome != hot_path.Answered {
		return false
	}
	state.stopped = true
	outcome := decide.Passed
	if !result.Endpoint {
		outcome = decide.Blocked
		g.drain(w, r, state)
	}
	state.incident = result.Incident
	state.status = result.Write(w, r)
	state.decision = decide.Output{Outcome: outcome, Status: state.status, Sources: result.Sources}
	g.finish(r, state)
	return true
}

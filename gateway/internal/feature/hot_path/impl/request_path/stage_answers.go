package request_path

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
	state.Answered = true
	outcome := decide.Passed
	if !result.Endpoint {
		outcome = decide.Blocked
		g.drain(w, r, state)
	}
	state.Incident = result.Incident
	state.enterDecision(decide.Output{Outcome: outcome, Status: result.Write(w, r), Sources: result.Sources})
	state.finish()
	return true
}

// humanCheckAnswered is answered for the browser check.
func (g *Gate) humanCheckAnswered(w http.ResponseWriter, r *http.Request, state *requestState, result hot_path.StageResult) bool {
	state.HumanCheckAnswered = result.Outcome == hot_path.Answered
	return g.answered(w, r, state, result)
}

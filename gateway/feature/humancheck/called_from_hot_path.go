package humancheck

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
)

// CalledFromHotPath is what runs with every request.
type CalledFromHotPath interface {
	// AnswerEndpoint takes the solution of a task. It comes before every check that could
	// refuse the visitor: a browser sends the solution to an address that no website has.
	AnswerEndpoint(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult
	// Answer sends the task to a visitor who has to solve one. overObservedLimit: a rate limit
	// that only observes was exceeded. It may take from r what the website must not see.
	Answer(r *http.Request, facts hot_path.RequestFacts, overObservedLimit bool) hot_path.StageResult
}

// NoHumanCheck checks no browser. It stands for the module in a build without it.
var NoHumanCheck CalledFromHotPath = noHumanCheck{}

type noHumanCheck struct{}

func (noHumanCheck) AnswerEndpoint(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	return hot_path.StageResult{}
}

func (noHumanCheck) Answer(*http.Request, hot_path.RequestFacts, bool) hot_path.StageResult {
	return hot_path.StageResult{}
}

var _ CalledFromHotPath = noHumanCheck{}

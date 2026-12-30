package behaviour

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
)

// CalledFromHotPath is what runs with every request.
type CalledFromHotPath interface {
	// Answer looks for a block of the client and takes the request into the rate limits. The
	// hot path asks only for a client whose address it knows. WouldHaveBlocked is a rate limit
	// that only observes. What the module has to remember of this request lies in the
	// WatchedRequest, which is never nil.
	Answer(r *http.Request, facts hot_path.RequestFacts) (hot_path.WatchedRequest, hot_path.StageResult)
}

// NoBehaviour watches nobody. It stands for the module in a build without it.
var NoBehaviour CalledFromHotPath = noBehaviour{}

type noBehaviour struct{}

func (noBehaviour) Answer(*http.Request, hot_path.RequestFacts) (hot_path.WatchedRequest, hot_path.StageResult) {
	return notWatched{}, hot_path.StageResult{}
}

type notWatched struct{}

func (notWatched) AnswerInspected(*http.Request, hot_path.InspectedRequest) hot_path.StageResult {
	return hot_path.StageResult{}
}

func (notWatched) Finished(hot_path.FinishedRequest) {}

var (
	_ CalledFromHotPath       = noBehaviour{}
	_ hot_path.WatchedRequest = notWatched{}
)

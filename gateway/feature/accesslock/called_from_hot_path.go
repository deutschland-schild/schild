package accesslock

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
)

// CalledFromHotPath is what runs with every request.
type CalledFromHotPath interface {
	// AnswerLockedWebsite keeps strangers out of a locked website. The hot path asks before
	// everything that could let a request pass. It may take from r what the website must not
	// see.
	AnswerLockedWebsite(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult
}

// NoAccessLocks locks no website. It stands for the module in a build without it.
var NoAccessLocks CalledFromHotPath = noAccessLocks{}

type noAccessLocks struct{}

func (noAccessLocks) AnswerLockedWebsite(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	return hot_path.StageResult{}
}

var _ CalledFromHotPath = noAccessLocks{}

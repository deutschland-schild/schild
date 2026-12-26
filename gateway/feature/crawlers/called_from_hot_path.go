package crawlers

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
)

// CalledFromHotPath is what runs with every request.
type CalledFromHotPath interface {
	// AnswerCrawler refuses a crawler that names itself and that the website does not want. It
	// counts what it refused, or would have refused.
	AnswerCrawler(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult
}

// NoCrawlers lets every crawler pass. It stands for the module in a build without it.
var NoCrawlers CalledFromHotPath = noCrawlers{}

type noCrawlers struct{}

func (noCrawlers) AnswerCrawler(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	return hot_path.StageResult{}
}

var _ CalledFromHotPath = noCrawlers{}

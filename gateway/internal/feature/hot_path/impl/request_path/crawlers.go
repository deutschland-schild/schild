package request_path

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// crawlerStop reports whether the crawler policy of the website answered the request.
// One it only would have blocked goes on and is recorded as would_block (enterCrawlers).
func (g *Gate) crawlerStop(w http.ResponseWriter, r *http.Request, state *requestState) bool {
	state.crawlers = state.mods.Crawlers.AnswerCrawler(r, state.Facts)
	state.CrawlersDecided = state.crawlers.Outcome == hot_path.Answered
	return g.answered(w, r, state, state.crawlers)
}

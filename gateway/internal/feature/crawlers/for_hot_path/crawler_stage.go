package for_hot_path

import (
	"io"
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

type crawlerStage struct {
	crawlers crawlers.CalledFromHotPath
}

// crawlerBody is the answer to a blocked crawler: short, plain, for a
// machine.
const crawlerBody = "This website does not allow this crawler.\n"

func NewCrawlerStage(crawlers crawlers.CalledFromHotPath) hot_path.CrawlerStage {
	return &crawlerStage{crawlers: crawlers}
}

// Answer refuses a crawler that names itself and that the policy of the website blocks
// (FEAT-07). In observe mode, and from an own address, it goes on. Without a policy that
// blocks something this costs one map lookup, and it allocates nothing.
func (s *crawlerStage) Answer(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult {
	policy := s.crawlers.CrawlerPolicy(facts.Website)
	if policy == nil {
		return hot_path.StageResult{}
	}
	bot := s.crawlers.BotOf(r.UserAgent())
	sources := policy.Match(bot, facts.Client)
	if sources == nil {
		return hot_path.StageResult{}
	}
	reason := ""
	switch {
	case facts.Mode == decide.ModeObserve:
		reason = decide.ReasonGatewayObserve
	case facts.FromOwnAddress():
		reason = decide.ReasonAllowlist
	default:
		policy.Count(bot, true)
		return hot_path.StageResult{Outcome: hot_path.Answered, Sources: sources, Write: writeRefusal}
	}
	policy.Count(bot, false)
	return hot_path.StageResult{Outcome: hot_path.WouldHaveBlocked, Sources: sources, Reason: reason}
}

func writeRefusal(w http.ResponseWriter, r *http.Request) (status int) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, crawlerBody)
	}
	return http.StatusForbidden
}

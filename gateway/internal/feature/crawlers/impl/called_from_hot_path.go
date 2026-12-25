package impl

import (
	"io"
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// crawlerBody is the answer to a blocked crawler: short, plain, for a
// machine.
const crawlerBody = "This website does not allow this crawler.\n"

// AnswerCrawler refuses a crawler that names itself and that the policy of the website blocks
// (FEAT-07). In observe mode, and from an own address, it goes on. Without a policy that
// blocks something this costs one map lookup, and it allocates nothing.
func (c *CrawlersState) AnswerCrawler(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult {
	policy := c.CompiledPolicyOf(facts.Website)
	if policy == nil {
		return hot_path.StageResult{}
	}
	bot := c.botOf(r.UserAgent())
	sources := policy.match(bot, facts.Client)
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
		policy.add(bot, outcomeBlocked)
		return hot_path.StageResult{Outcome: hot_path.Answered, Sources: sources, Write: writeRefusal}
	}
	policy.add(bot, outcomeWouldBlock)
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

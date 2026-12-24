package gate

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// States of reqInfo.crawler (FEAT-07).
const (
	crawlerNone uint8 = iota
	crawlerWould
	crawlerBlocked
)

// crawlerStop reports whether the crawler policy of the website answered the request.
// One it only would have blocked goes on and is recorded as would_block.
func (g *Gate) crawlerStop(w http.ResponseWriter, r *http.Request, ri *reqInfo) bool {
	result := ri.mods.Crawlers.Answer(r, ri.facts)
	switch result.Outcome {
	case hot_path.GoesOn:
		return false
	case hot_path.WouldHaveBlocked:
		ri.crawler = crawlerWould
	case hot_path.Answered:
		ri.crawler = crawlerBlocked
	}
	ri.crawlerSources, ri.crawlerReason = result.Sources, result.Reason
	return g.answered(w, r, ri, result)
}

// crawlerOutcome turns a request a crawler rule would have blocked into
// would_block when nothing else decided more (FEAT-07). It reports whether the
// outcome is the crawler rule's alone: such a request is no WAF detection,
// pins no context and is sampled like an unremarkable one.
func crawlerOutcome(ri *reqInfo) bool {
	if ri.crawler != crawlerWould || ri.decision.Outcome != decide.Passed {
		return false
	}
	ri.decision.Outcome = decide.WouldBlock
	ri.decision.WouldBlockReason = ri.crawlerReason
	ri.decision.Sources = ri.crawlerSources
	return true
}

package gate

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// States of requestState.crawler (FEAT-07).
const (
	crawlerNone uint8 = iota
	crawlerWould
	crawlerBlocked
)

// crawlerStop reports whether the crawler policy of the website answered the request.
// One it only would have blocked goes on and is recorded as would_block.
func (g *Gate) crawlerStop(w http.ResponseWriter, r *http.Request, state *requestState) bool {
	result := state.mods.Crawlers.Answer(r, state.facts)
	switch result.Outcome {
	case hot_path.GoesOn:
		return false
	case hot_path.WouldHaveBlocked:
		state.crawler = crawlerWould
	case hot_path.Answered:
		state.crawler = crawlerBlocked
	}
	state.crawlerSources, state.crawlerReason = result.Sources, result.Reason
	return g.answered(w, r, state, result)
}

// crawlerOutcome turns a request a crawler rule would have blocked into
// would_block when nothing else decided more (FEAT-07). It reports whether the
// outcome is the crawler rule's alone: such a request is no WAF detection,
// pins no context and is sampled like an unremarkable one.
func crawlerOutcome(state *requestState) bool {
	if state.crawler != crawlerWould || state.decision.Outcome != decide.Passed {
		return false
	}
	state.decision.Outcome = decide.WouldBlock
	state.decision.WouldBlockReason = state.crawlerReason
	state.decision.Sources = state.crawlerSources
	return true
}

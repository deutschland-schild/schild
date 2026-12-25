package request_ring

import (
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// isStopped reports whether schild stopped the request (the "stopped" of the
// monitoring counters; fail_closed is not stopped).
func isStopped(o uint8) bool {
	return o == reqring.OutcomeBlockedWAF || o == reqring.OutcomeBlockedBehaviour || o == reqring.OutcomeRateLimited || o == reqring.OutcomeRejectedLimit || o == reqring.OutcomeBlockedCrawler
}

// isWAFAlert reports whether a record is a WAF alert (detection): blocked by the
// WAF or would have been.
// A would_block of the crawler policy alone is no alert (FEAT-07).
func (r *ringRecord) isWAFAlert() bool {
	return (r.Outcome == reqring.OutcomeBlockedWAF || r.Outcome == reqring.OutcomeWouldBlock) && !r.Crawler
}

// isForwardedBrowser: the record makes its client a visitor (contract
// monitoring.Visitor): a browser request schild forwarded.
func (r *ringRecord) isForwardedBrowser() bool {
	return int(r.BotCat) == len(cm.BotCategories)-1 && !r.HasBot && (r.Outcome == reqring.OutcomePassed || r.Outcome == reqring.OutcomeWouldBlock)
}

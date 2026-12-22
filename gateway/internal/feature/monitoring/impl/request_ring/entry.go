package request_ring

import (
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// stopped reports whether schild stopped the request (the "stopped" of the
// monitoring counters; fail_closed is not stopped).
func stopped(o uint8) bool {
	return o == reqring.OutBlockedWAF || o == reqring.OutBlockedBehaviour || o == reqring.OutRateLimited || o == reqring.OutRejectedLimit || o == reqring.OutBlockedCrawler
}

// alert reports whether a record is a WAF alert (detection): blocked by the
// WAF or would have been.
// A would_block of the crawler policy alone is no alert (FEAT-07).
func alert(r *Rec) bool {
	return (r.Outcome == reqring.OutBlockedWAF || r.Outcome == reqring.OutWouldBlock) && !r.Crawler
}

// browserFwd: the record makes its client a visitor (contract
// monitoring.Visitor): a browser request schild forwarded.
func browserFwd(r *Rec) bool {
	return int(r.BotCat) == len(cm.BotCategories)-1 && !r.HasBot && (r.Outcome == reqring.OutPassed || r.Outcome == reqring.OutWouldBlock)
}

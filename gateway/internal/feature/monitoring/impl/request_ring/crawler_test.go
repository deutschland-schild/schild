package request_ring

import (
	"testing"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// FEAT-07: blocked_crawler and the crawler flag survive the codec; a would_block
// of the crawler policy alone is no alert, a blocked crawler is stopped.
func TestCrawlerRecord(t *testing.T) {
	if cr.Outcomes[reqring.OutcomeBlockedCrawler] != cr.BlockedCrawler {
		t.Fatalf("index %d is %s", reqring.OutcomeBlockedCrawler, cr.Outcomes[reqring.OutcomeBlockedCrawler])
	}
	for _, rec := range []ringRecord{
		{T: 5, Site: "s", Outcome: reqring.OutcomeBlockedCrawler, Crawler: true, HasBot: true, Bot: 42, Verif: reqring.VerificationClaimed, NRules: 0},
		{T: 6, Site: "s", Outcome: reqring.OutcomeWouldBlock, Crawler: true, HasBot: true, Bot: 42, Verif: reqring.VerificationMismatch, NRules: 3, Rules: [3]string{"a", "b", "c"}},
		{T: 7, Site: "s", Outcome: reqring.OutcomeWouldBlock, HasBot: true, Bot: 42, Verif: reqring.VerificationVerified},
	} {
		b := appendRecord(nil, &rec, 0, nil)
		var got ringRecord
		if err := decodeRecord(b, 0, nil, &got); err != nil || got.Outcome != rec.Outcome || got.Crawler != rec.Crawler || got.NRules != rec.NRules || got.Bot != rec.Bot {
			t.Fatalf("%+v: %+v %v", rec, got, err)
		}
	}
	if (&ringRecord{Outcome: reqring.OutcomeWouldBlock, Crawler: true}).isWAFAlert() || (&ringRecord{Outcome: reqring.OutcomeBlockedCrawler, Crawler: true}).isWAFAlert() {
		t.Fatal("a crawler rule alone is no alert")
	}
	if !(&ringRecord{Outcome: reqring.OutcomeWouldBlock}).isWAFAlert() || !(&ringRecord{Outcome: reqring.OutcomeBlockedWAF}).isWAFAlert() {
		t.Fatal("WAF alerts stay alerts")
	}
	if !isStopped(reqring.OutcomeBlockedCrawler) || isStopped(reqring.OutcomeWouldBlock) {
		t.Fatal("stopped")
	}
	b := appendRecord(nil, &ringRecord{T: 1, Site: "s", Outcome: reqring.OutcomeBlockedCrawler + 1}, 0, nil)
	if err := decodeRecord(b, 0, nil, &ringRecord{}); err == nil {
		t.Fatal("an unknown outcome is corrupt")
	}
}

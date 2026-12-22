package request_ring

import (
	"testing"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// FEAT-07: blocked_crawler and the crawler flag survive the codec; a would_block
// of the crawler policy alone is no alert, a blocked crawler is stopped.
func TestCrawlerRecord(t *testing.T) {
	if cr.Outcomes[reqring.OutBlockedCrawler] != cr.BlockedCrawler {
		t.Fatalf("index %d is %s", reqring.OutBlockedCrawler, cr.Outcomes[reqring.OutBlockedCrawler])
	}
	for _, rec := range []Rec{
		{T: 5, Site: "s", Outcome: reqring.OutBlockedCrawler, Crawler: true, HasBot: true, Bot: 42, Verif: reqring.VerifClaimed, NRules: 0},
		{T: 6, Site: "s", Outcome: reqring.OutWouldBlock, Crawler: true, HasBot: true, Bot: 42, Verif: reqring.VerifMismatch, NRules: 3, Rules: [3]string{"a", "b", "c"}},
		{T: 7, Site: "s", Outcome: reqring.OutWouldBlock, HasBot: true, Bot: 42, Verif: reqring.VerifVerified},
	} {
		b := appendRec(nil, &rec, 0, nil)
		var got Rec
		if err := decodeRec(b, 0, nil, &got); err != nil || got.Outcome != rec.Outcome || got.Crawler != rec.Crawler || got.NRules != rec.NRules || got.Bot != rec.Bot {
			t.Fatalf("%+v: %+v %v", rec, got, err)
		}
	}
	if alert(&Rec{Outcome: reqring.OutWouldBlock, Crawler: true}) || alert(&Rec{Outcome: reqring.OutBlockedCrawler, Crawler: true}) {
		t.Fatal("a crawler rule alone is no alert")
	}
	if !alert(&Rec{Outcome: reqring.OutWouldBlock}) || !alert(&Rec{Outcome: reqring.OutBlockedWAF}) {
		t.Fatal("WAF alerts stay alerts")
	}
	if !stopped(reqring.OutBlockedCrawler) || stopped(reqring.OutWouldBlock) {
		t.Fatal("stopped")
	}
	b := appendRec(nil, &Rec{T: 1, Site: "s", Outcome: reqring.OutBlockedCrawler + 1}, 0, nil)
	if err := decodeRec(b, 0, nil, &Rec{}); err == nil {
		t.Fatal("an unknown outcome is corrupt")
	}
}

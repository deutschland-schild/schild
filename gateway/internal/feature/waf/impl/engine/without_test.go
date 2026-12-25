package engine

import (
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// FEAT-02, FEAT-04: a website that has a repository off reads a request as a gateway
// that has not loaded its rules.
func TestAnalysisWithoutARepository(t *testing.T) {
	analysis := func() *waf.Analysis {
		return &waf.Analysis{
			Matches: []waf.Match{
				{ID: 941100, Source: waf.SourceCRS, Msg: "XSS", Points: 5, Tags: []string{"attack-xss"}},
				{ID: 100200, Source: waf.SourceLocal, Msg: "own rule", Points: 0},
				{ID: 60000001, Source: waf.SourceCrowdsec, Msg: "patch", Hub: &waf.HubRule{}},
				{ID: internalArgsLimitGet, Source: waf.SourceInternal, Msg: "too many arguments"},
			},
			CRSAnomaly: 10, CRSBlock: true, CRSInbound: true, LocalBlock: true, ArgsLimit: true, HasHub: true,
			Threshold: 5, Score: 80, MatchedIDs: []int{100200, 941100}, TopMsg: "XSS", Category: "xss",
		}
	}
	ids := func(a *waf.Analysis) []int {
		var out []int
		for _, m := range a.Matches {
			out = append(out, m.ID)
		}
		return out
	}

	a := analysis()
	a.Without(false, false)
	if a.Score != 80 || len(a.Matches) != 4 || a.TopMsg != "XSS" {
		t.Errorf("nothing off changed the analysis: %+v", a)
	}

	a = analysis()
	a.Without(true, false)
	if a.CRSAnomaly != 0 || a.CRSBlock || a.CRSInbound || !a.LocalBlock || a.Score != 40 {
		t.Errorf("crs off: anomaly %d, block %v, local block %v, score %d; want 0, false, true, 40", a.CRSAnomaly, a.CRSBlock, a.LocalBlock, a.Score)
	}
	if got := ids(a); !slices.Equal(got, []int{100200, 60000001, internalArgsLimitGet}) || !slices.Equal(a.MatchedIDs, []int{100200}) {
		t.Errorf("crs off: matches %v, matched ids %v", got, a.MatchedIDs)
	}
	if a.TopMsg != "own rule" || a.Category != "local-rule" {
		t.Errorf("crs off: top message %q, category %q; want those of the local rule", a.TopMsg, a.Category)
	}

	a = analysis()
	a.Without(false, true)
	if !a.CRSBlock || a.LocalBlock || a.Score != 80 || !slices.Equal(a.MatchedIDs, []int{941100}) || a.TopMsg != "XSS" {
		t.Errorf("local off: %+v", a)
	}

	a = analysis()
	a.Without(true, true)
	if a.Score != 0 || a.CRSBlock || a.LocalBlock || len(a.MatchedIDs) != 0 || !a.ArgsLimit || !a.HasHub {
		t.Errorf("both off: %+v", a)
	}
	if got := ids(a); !slices.Equal(got, []int{60000001, internalArgsLimitGet}) {
		t.Errorf("both off: matches %v, want the hub match and the limit of the gateway", got)
	}
}

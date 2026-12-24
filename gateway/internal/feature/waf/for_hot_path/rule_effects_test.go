package for_hot_path

import (
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// rulesInDetect is a WAF that has no rules, and whose repositories only detect.
type rulesInDetect struct{}

func (rulesInDetect) Instance() waf.Instance { return nil }

func (rulesInDetect) Released(netip.Addr, string, time.Time) bool { return false }

func (rulesInDetect) CountInspection([]string, time.Duration, time.Time) {}

func (rulesInDetect) Effect(_ string, _ rules.Repository, _ int, mode string, now time.Time) rules.Rule {
	return rules.Compute(rules.Input{Mode: mode, State: rules.StateDetect, Origin: rules.OriginRelease, Now: now.Unix()})
}

// Nothing of a match in detect may feed a counter that later blocks.
func TestHubDetectFeedsNoBehaviourCounter(t *testing.T) {
	matches := []waf.Match{{ID: 60000000, Source: waf.SourceCrowdsec, Hub: &waf.HubRule{BaseID: 60000000}}}
	if got := countedRules(matches); len(got) != 0 {
		t.Fatalf("waf_repeat input: %v", got)
	}
	matches[0].Counts = true
	if got := countedRules(matches); len(got) != 1 {
		t.Fatalf("a real block must count: %v", got)
	}
}

// The CRS in detect blocks nothing and feeds no counter, also in autoblock.
func TestCRSInDetect(t *testing.T) {
	a := &waf.Analysis{CRSBlock: true, Matches: []waf.Match{{ID: 941100, Source: waf.SourceCRS, Points: 5}}}
	hits := NewInspectStage(rulesInDetect{}).applyRules(a, hot_path.RequestFacts{Start: time.Now(), Mode: decide.ModeAutoblock})
	if got := countedRules(a.Matches); len(got) != 0 || len(hits) != 1 || hits[0].Action != rules.ActionWouldBlock || hits[0].WouldBlockReason != rules.WouldBlockSourceDetect {
		t.Fatalf("crs in detect: ids %v, hits %+v", got, hits)
	}
}

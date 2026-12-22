package dashboard

import (
	"testing"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// withUnlistedRules sorts by requests descending even when the request ring
// added no rule: the endpoint keeps its pre-refactor ordering for the rules
// that the monitoring rings already list (adversarial review: the sort used
// to run only when an unlisted rule was appended).
func TestWithUnlistedRulesSortsWithoutAddedRules(t *testing.T) {
	items := []cm.TopEntry{
		{Key: "r-low", Requests: 1},
		{Key: "r-high", Requests: 9},
		{Key: "r-mid", Requests: 4},
	}
	st := &reqring.AlertStats{Rules: map[string]*reqring.RuleStats{
		"r-low":  {Detections: 1},
		"r-high": {Detections: 9},
		"r-mid":  {Detections: 4},
	}}
	got := withUnlistedRules(append([]cm.TopEntry(nil), items...), st)
	want := []string{"r-high", "r-mid", "r-low"}
	if len(got) != len(want) {
		t.Fatalf("got %d rules, want %d", len(got), len(want))
	}
	for i, key := range want {
		if got[i].Key != key {
			t.Fatalf("order %v, want %v", keys(got), want)
		}
	}
}

// A ring that is not there leaves the items as they are: nothing to join.
func TestWithUnlistedRulesNilStatsLeavesItemsUnsorted(t *testing.T) {
	items := []cm.TopEntry{{Key: "a", Requests: 1}, {Key: "b", Requests: 2}}
	got := withUnlistedRules(append([]cm.TopEntry(nil), items...), nil)
	if got[0].Key != "a" || got[1].Key != "b" {
		t.Fatalf("order changed without a ring: %v", keys(got))
	}
}

// A rule the ring saw is appended with its ring counts and sorted with the
// rest by requests descending.
func TestWithUnlistedRulesAppendsAndSorts(t *testing.T) {
	items := []cm.TopEntry{{Key: "r-a", Requests: 2}}
	st := &reqring.AlertStats{Rules: map[string]*reqring.RuleStats{
		"r-a": {Detections: 2},
		"r-b": {Detections: 7, Blocked: 3, WouldBlock: 1},
	}}
	got := withUnlistedRules(items, st)
	want := []string{"r-b", "r-a"}
	for i, key := range want {
		if got[i].Key != key {
			t.Fatalf("order %v, want %v", keys(got), want)
		}
	}
	if got[0].Requests != 7 || got[0].Stopped != 3 || got[0].WouldBlock != 1 {
		t.Fatalf("appended entry %+v", got[0])
	}
}

func keys(items []cm.TopEntry) []string {
	out := make([]string, len(items))
	for i, e := range items {
		out[i] = e.Key
	}
	return out
}

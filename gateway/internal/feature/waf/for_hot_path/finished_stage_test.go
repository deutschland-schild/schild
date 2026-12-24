package for_hot_path

import (
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// countsInspections notes what the stage counts.
type countsInspections struct {
	rulesInDetect
	rules []string
	took  time.Duration
	at    time.Time
	calls int
}

func (c *countsInspections) CountInspection(ruleKeys []string, took time.Duration, now time.Time) {
	c.rules, c.took, c.at = ruleKeys, took, now
	c.calls++
}

// Only what the rules saw counts, at the time the request ended.
func TestFinishedRequestsCount(t *testing.T) {
	counts := new(countsInspections)
	stage := NewFinishedStage(counts)
	start := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	request := hot_path.FinishedRequest{Facts: hot_path.RequestFacts{Start: start}, Duration: 2 * time.Second}
	stage.Finished(request)
	if counts.calls != 0 {
		t.Fatal("a request that no rule saw is counted")
	}
	request.WAFInspected, request.WAFDuration, request.WAFRuleKeys = true, 3*time.Millisecond, []string{"941100", "1000001"}
	stage.Finished(request)
	if counts.calls != 1 || !slices.Equal(counts.rules, request.WAFRuleKeys) || counts.took != 3*time.Millisecond || !counts.at.Equal(start.Add(2*time.Second)) {
		t.Errorf("counted: %+v", counts)
	}
}

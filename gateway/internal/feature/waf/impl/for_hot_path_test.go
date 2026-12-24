package impl

import (
	"maps"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// Only what the rules saw counts, at the time the request ended.
func TestFinishedRequestsCount(t *testing.T) {
	state := NewWAFState(modules.SchildCore{})
	// The request ends in the next hour and the next minute: both are counted there.
	start := time.Date(2026, 12, 24, 9, 59, 59, 0, time.UTC)
	request := hot_path.FinishedRequest{Facts: hot_path.RequestFacts{Start: start}, Duration: 2 * time.Second}
	end := start.Add(request.Duration)
	state.Finished(request)
	if _, known := state.InspectionTime(0.95, end); known || len(state.hits.ofLastDay(end)) != 0 {
		t.Fatal("a request that no rule saw is counted")
	}
	request.WAFInspected, request.WAFDuration, request.WAFRuleKeys = true, 3*time.Millisecond, []string{"941100", "1000001"}
	state.Finished(request)
	if hits := state.hits.ofLastDay(end); !maps.Equal(hits, map[string]int64{"941100": 1, "1000001": 1}) || len(state.hits.ofLastDay(start)) != 0 {
		t.Errorf("hits %v, at the start of the request %v", hits, state.hits.ofLastDay(start))
	}
	if took, known := state.InspectionTime(0.95, end); !known || took < 3 || took > 3*1.25 {
		t.Errorf("the rules took %v ms, known %v", took, known)
	}
	if _, known := state.InspectionTime(0.95, start); known {
		t.Error("the time counts from the start of the request")
	}
}

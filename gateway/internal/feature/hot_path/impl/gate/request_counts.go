package gate

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_counters"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// countOutcome adds the request, its evaluation and its outcome to the
// counters.
func (g *Gate) countOutcome(state *requestState, outcome string, now time.Time) {
	g.Counters.Add(request_counters.Requests, 1, now)
	if state.evaluated {
		g.Counters.Add(request_counters.Evaluated, 1, now)
	}
	switch outcome {
	case decide.Blocked:
		g.Counters.Add(request_counters.Blocked, 1, now)
		if !state.stopped && !state.waiting && !state.quiet && !state.joined {
			g.Counters.Add(request_counters.Incidents, 1, now)
		}
	case decide.WouldBlock:
		g.Counters.Add(request_counters.WouldBlock, 1, now)
	}
}

// RequestCounts are the counters of the last 24 hours.
func (g *Gate) RequestCounts(now time.Time) hot_path.RequestCounts {
	day := func(kind int) int64 { return g.Counters.Sum(kind, 24*time.Hour, now) }
	return hot_path.RequestCounts{
		Requests: day(request_counters.Requests), Inspected: day(request_counters.Evaluated), Blocked: day(request_counters.Blocked),
		WouldBlock: day(request_counters.WouldBlock), Incidents: day(request_counters.Incidents),
		RequestsByHour: g.Counters.Hourly(request_counters.Requests, now), BlockedByHour: g.Counters.Hourly(request_counters.Blocked, now),
		WouldBlockByHour: g.Counters.Hourly(request_counters.WouldBlock, now),
	}
}

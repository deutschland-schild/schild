package request_path

import (
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_counters"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// requestCounting is the listener of the hot path itself. It counts every request for the last
// 24 hours, for Prometheus and for the hourly statistics.
type requestCounting struct{ gate *Gate }

func (c requestCounting) Finished(request hot_path.FinishedRequest) {
	if request.Panicked {
		return // the handler counts it as a hard limit
	}
	g, now := c.gate, request.Facts.Start.Add(request.Duration)
	outcome := request.Outcome
	if request.LimitCode == hard_limits.ErrClientGone.Code {
		// Nobody blocked this request: the client left or stalled (ADR-0003).
		outcome = bodylimit.OutcomeClientGone
	}
	if g.Summary != nil {
		g.Summary(outcome, request.Facts.Geo.Country, now)
	}
	if g.Metrics != nil {
		g.Metrics.Requests.WithLabelValues(outcome).Inc()
		if request.WAFInspected {
			g.Metrics.WAFSeconds.Observe(request.WAFDuration.Seconds())
		}
	}
	g.Counters.Add(request_counters.Requests, 1, now)
	if request.WAFInspected {
		g.Counters.Add(request_counters.Evaluated, 1, now)
	}
	switch outcome {
	case decide.Blocked:
		g.Counters.Add(request_counters.Blocked, 1, now)
		if request.DrewIncident() {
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

var _ hot_path.FinishedStage = requestCounting{}

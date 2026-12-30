package internal

import (
	"net/http"
	"time"
)

// realtimePoint is one minute.
type realtimePoint struct {
	T          string `json:"t"`
	Requests   int64  `json:"requests"`
	Stopped    int64  `json:"stopped"`
	WouldBlock int64  `json:"would_block"`
	Visitors   *int64 `json:"visitors"`
	Partial    bool   `json:"partial"`
}

// realtime is the answer of getRealtime: the last 30 minutes. Visitors
// count people (no recognised bots), requests count everything.
type realtime struct {
	Website      string          `json:"website"`
	GeneratedAt  string          `json:"generated_at"`
	Visitors5m   *int64          `json:"visitors_5m"`
	Requests5m   int64           `json:"requests_5m"`
	Stopped5m    int64           `json:"stopped_5m"`
	WouldBlock5m int64           `json:"would_block_5m"`
	Points       []realtimePoint `json:"points"`
}

func (s *IntegrationAPIService) getRealtime(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	if s.refuseWithoutMonitoring(w) {
		return
	}
	now := s.now()
	nodes := s.monitoringNumbers
	rt, err := nodes.Realtime(session.Website, now)
	if err != nil {
		s.writeQueryProblem(w, err)
		return
	}
	out := realtime{Website: session.Website, GeneratedAt: formatTime(now), Points: []realtimePoint{}}
	df := s.dataFrom(r.Context(), session.Website)
	if now.Add(-5 * time.Minute).Before(df) {
		// The website's data begins inside the window: the totals of the
		// last five minutes would hold what came before it.
		writeJSON(w, out)
		return
	}
	out.Visitors5m, out.Requests5m, out.Stopped5m, out.WouldBlock5m = rt.Visitors5m, rt.Requests5m, rt.Stopped5m, rt.WouldBlock5m
	for _, p := range rt.Points {
		if t, err := time.Parse("2006-01-02T15:04:05Z", p.T); err == nil && t.Before(df) {
			continue
		}
		out.Points = append(out.Points, realtimePoint(p))
	}
	writeJSON(w, out)
}

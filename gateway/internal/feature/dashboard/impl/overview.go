package impl

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// Reason codes of the overview (baseline protection).
func (s *DashboardService) reasons(now time.Time) []string {
	var out []string
	if !s.Ready() {
		out = append(out, "waf_down")
	}
	c := s.Config()
	switch c.Rules.CRS.State {
	case "off":
		out = append(out, "crs_off")
	case "detect":
		out = append(out, "crs_detect")
	}
	if g := s.geoSource(); !g.Loaded || g.Source == "" || now.Sub(g.BuiltAt) > 60*24*time.Hour {
		out = append(out, "geo_db_old")
	}
	if s.ProxiesTooBroad {
		out = append(out, "trusted_proxies_too_broad")
	}
	if s.ProxyMissing(now) {
		out = append(out, "trusted_proxies_missing")
	}
	if s.SettingsDropped() {
		out = append(out, "dashboard_settings_dropped")
	}
	if s.ClusterReasons != nil {
		out = append(out, s.ClusterReasons()...)
	}
	return out
}

func (s *DashboardService) getOverview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Overview(r.Context()))
}

// counters24hCoverage: Overview.counters_24h.partial and .since (FEAT-04 open
// items). The counters are in memory since schild's start, so a start
// inside the window makes them partial, counted since that start. Events
// dropped inside the window (writer queue full or a failed write) make
// them partial too, as the contract says. Events deleted by the size cap
// leave no signal here yet.
func counters24hCoverage(now, started, lastDrop time.Time) (partial bool, since string) {
	from := now.Add(-24 * time.Hour)
	if !started.IsZero() && started.After(from) {
		partial, since = true, ts(started)
	}
	if !lastDrop.IsZero() && lastDrop.After(from) {
		partial = true
	}
	return partial, since
}

// Overview builds the Overview (also served to agents in getAgentStatus).
func (s *DashboardService) Overview(ctx context.Context) Overview {
	s.findModules()
	now := s.now()
	c := s.Config()
	codes := s.reasons(now)
	s.mu.Lock()
	current := map[string]bool{}
	for _, code := range codes {
		current[code] = true
		if _, ok := s.reasonsSince[code]; !ok {
			s.reasonsSince[code] = now
		}
	}
	for code := range s.reasonsSince {
		if !current[code] {
			delete(s.reasonsSince, code)
		}
	}
	gs := Baseline{State: "active", Reasons: []Reason{}}
	for _, code := range codes {
		gs.Reasons = append(gs.Reasons, Reason{Code: code, Since: ts(s.reasonsSince[code])})
	}
	s.mu.Unlock()
	switch {
	case current["waf_down"]:
		gs.State = "off"
	case len(codes) > 0:
		gs.State = "degraded"
	}
	ov := Overview{GeneratedAt: ts(now), Profile: c.Profile, Baseline: gs,
		Version: buildinfo.String()}
	day := 24 * time.Hour
	ov.Counters24h = Counters{
		Requests: s.Requests24h.Sum(stats.Requests, day, now), Evaluated: s.Requests24h.Sum(stats.Evaluated, day, now),
		Blocked: s.Requests24h.Sum(stats.Blocked, day, now), WouldBlock: s.Requests24h.Sum(stats.WouldBlock, day, now),
		Incidents: s.Requests24h.Sum(stats.Incidents, day, now),
	}
	var lastDrop time.Time
	if s.Events != nil {
		lastDrop = s.Events.LastDropped()
	}
	// Rows the size cap deleted inside the window also make the counters
	// partial.
	if s.St != nil {
		if t := s.St.LastCapDeleted(); t.After(lastDrop) {
			lastDrop = t
		}
	}
	ov.Counters24h.Partial, ov.Counters24h.Since = counters24hCoverage(now, s.Started, lastDrop)
	ov.Series24h = &Series24h{
		Requests: s.Requests24h.Hourly(stats.Requests, now), Blocked: s.Requests24h.Hourly(stats.Blocked, now),
		WouldBlock: s.Requests24h.Hourly(stats.WouldBlock, now),
	}
	if p := s.Latency.Quantile(0.95, now); !math.IsNaN(p) {
		v := math.Round(p*1000) / 1000
		ov.Counters24h.P95OverheadMS = &v
	}
	ov.Rules = OverviewRules{CRSVersion: buildinfo.CRSVersion}
	ov.GeoDB = geoDB(s.geoSource())
	ov.Servers = s.serversSummary(ctx)
	return ov
}

// ---------------------------------------------------------------- SSE

func (s *DashboardService) streamEvents(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	f := q.eventFilter()
	f.Site = s.siteParam(q)
	if q.failed(w) {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		s.internal(w, errNoFlush)
		return
	}
	ctx := r.Context()
	// Subscribe first so a commit during the initial read wakes us up.
	var changed <-chan struct{}
	if s.Events != nil {
		var unsubscribe func()
		changed, unsubscribe = s.Events.Bus().Subscribe()
		defer unsubscribe()
	}
	through, err := s.St.MaxSeq(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	cursor, err := s.streamCursor(ctx, r, through)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeStreamHead(w, fl)
	every := s.streamCheck
	if every <= 0 {
		every = 15 * time.Second
	}
	keep := time.NewTicker(every)
	defer keep.Stop()
	heartbeat := func() bool { return s.writeHeartbeat(w, fl, r) }
	// Read each committed range with the same SQL filter as the history.
	// A ticker check between pages keeps session checks active during replay.
	const pageSize = 128
	for {
		if !pumpStreamTick(ctx, keep, heartbeat) {
			return
		}
		if cursor < through {
			var ok bool
			if through, cursor, ok = s.replayEvents(ctx, w, fl, f, cursor, through, pageSize); !ok {
				return
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-s.stopping:
			return
		case <-keep.C:
			if !heartbeat() {
				return
			}
		case <-changed:
			through, err = s.St.MaxSeq(ctx)
			if err != nil {
				return
			}
		}
	}
}

// streamCursor resolves the resume position from the Last-Event-ID header,
// falling back to the current head when the event is unknown or too long.
func (s *DashboardService) streamCursor(ctx context.Context, r *http.Request, through int64) (int64, error) {
	if last := r.Header.Get("Last-Event-ID"); last != "" && len(last) <= 64 {
		e, err := s.St.GetEvent(ctx, last)
		switch {
		case err == nil:
			return e.Seq, nil
		case !errors.Is(err, store.ErrNotFound):
			return 0, err
		}
	}
	return through, nil
}

func writeStreamHead(w http.ResponseWriter, fl http.Flusher) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	_, _ = w.Write([]byte("retry: 3000\n\n"))
	fl.Flush()
}

// writeHeartbeat reports false when the session ended or the write failed.
func (s *DashboardService) writeHeartbeat(w http.ResponseWriter, fl http.Flusher, r *http.Request) bool {
	if s.currentSession(r) == nil {
		return false
	}
	if _, err := w.Write([]byte(": keep-alive\n\n")); err != nil {
		return false
	}
	fl.Flush()
	return true
}

// pumpStreamTick serves the non-blocking ticker check at the top of the loop
// and reports false when the stream must end.
func pumpStreamTick(ctx context.Context, keep *time.Ticker, heartbeat func() bool) bool {
	select {
	case <-ctx.Done():
		return false
	case <-keep.C:
		return heartbeat()
	default:
		return true
	}
}

// replayEvents pages through committed events up to through. It returns the
// advanced head, the new cursor and false when the stream must end.
func (s *DashboardService) replayEvents(ctx context.Context, w http.ResponseWriter, fl http.Flusher, f store.EventFilter,
	cursor, through int64, pageSize int) (int64, int64, bool) {
	rows, err := s.St.EventsAfter(ctx, f, cursor, through, pageSize)
	if err != nil {
		return through, cursor, false
	}
	for _, row := range rows {
		if ctx.Err() != nil || !writeEvent(w, row) {
			return through, cursor, false
		}
		cursor = row.Seq
	}
	if len(rows) < pageSize {
		cursor = through
	}
	if len(rows) > 0 {
		fl.Flush()
	}
	return through, cursor, true
}

func writeEvent(w http.ResponseWriter, row *store.EventRow) bool {
	b, err := json.Marshal(summarize(row))
	if err != nil {
		return true
	}
	if _, err := w.Write([]byte("id: " + row.ID + "\ndata: ")); err != nil {
		return false
	}
	if _, err := w.Write(b); err != nil {
		return false
	}
	_, err = w.Write([]byte("\n\n"))
	return err == nil
}

var errNoFlush = errors.New("dashboard: response writer cannot flush")

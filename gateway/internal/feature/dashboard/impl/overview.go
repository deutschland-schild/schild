package impl

import (
	"context"
	"math"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// Overview is the answer of getOverview, the start page.
type Overview struct {
	GeneratedAt string             `json:"generated_at"`
	Profile     string             `json:"profile"`
	Baseline    overviewBaseline   `json:"baseline"`
	Counters24h overviewCounters   `json:"counters_24h"`
	Rules       overviewRules      `json:"rules"`
	GeoDB       *overviewGeoDB     `json:"geo_db,omitempty"`
	Version     string             `json:"version,omitempty"`
	Series24h   *overviewSeries24h `json:"series_24h,omitempty"`
	// Servers is the v0.3 Server card (FEAT-16); nil while the
	// server check is missing and before the first report.
	Servers *servercheck.ServersSummary `json:"servers,omitempty"`
}

// overviewSeries24h holds hourly counts for the overview sparklines (contracts
// v0.1): 24 buckets each, oldest first, the last ending at generated_at.
type overviewSeries24h struct {
	Requests   []int64 `json:"requests"`
	Blocked    []int64 `json:"blocked"`
	WouldBlock []int64 `json:"would_block"`
}

// overviewBaseline is the local baseline protection ("Grundschutz aktiv" in the dashboard).
type overviewBaseline struct {
	State   string           `json:"state"`
	Reasons []overviewReason `json:"reasons"`
}

// overviewReason says why the baseline protection is degraded or off.
type overviewReason struct {
	Code  string `json:"code"`
	Since string `json:"since"`
}

// overviewCounters are those of the last 24 h.
type overviewCounters struct {
	Requests      int64    `json:"requests"`
	Evaluated     int64    `json:"evaluated"`
	Blocked       int64    `json:"blocked"`
	WouldBlock    int64    `json:"would_block"`
	Incidents     int64    `json:"incidents"`
	P95OverheadMS *float64 `json:"p95_overhead_ms,omitempty"`
	// Partial and Since: the counters do not cover
	// the full 24 h, and the start of the counted window when later than
	// generated_at - 24 h.
	Partial bool   `json:"partial,omitempty"`
	Since   string `json:"since,omitempty"`
}

type overviewRules struct {
	CRSVersion string `json:"crs_version"`
}

// wafRules is the module that inspects the requests, nil without it.
func (s *DashboardService) wafRules() waf.Rules {
	m, _, _ := modules.Find[waf.Rules](s.core.Services()) // two are refused with their config
	return m
}

// reasons are the codes of what is wrong with the baseline protection now.
func (s *DashboardService) reasons(now time.Time) []string {
	var out []string
	if !s.Ready() {
		out = append(out, "waf_down")
	}
	switch state, _ := waf.CRSInForce(s.wafRules()); state {
	case rules.StateOff:
		out = append(out, "crs_off")
	case rules.StateDetect:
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
	if r := s.rules(); s.SettingsDropped() || r != nil && r.SettingsDropped() {
		out = append(out, "dashboard_settings_dropped")
	}
	if group := cluster.Of(s.core); group != nil {
		out = append(out, group.Reasons()...)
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
		partial, since = true, timeText(started)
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
	c := s.config()
	codes := s.reasons(now)
	s.state.lock.Lock()
	current := map[string]bool{}
	for _, code := range codes {
		current[code] = true
		if _, ok := s.state.reasonsSince[code]; !ok {
			s.state.reasonsSince[code] = now
		}
	}
	for code := range s.state.reasonsSince {
		if !current[code] {
			delete(s.state.reasonsSince, code)
		}
	}
	baseline := overviewBaseline{State: "active", Reasons: []overviewReason{}}
	for _, code := range codes {
		baseline.Reasons = append(baseline.Reasons, overviewReason{Code: code, Since: timeText(s.state.reasonsSince[code])})
	}
	s.state.lock.Unlock()
	switch {
	case current["waf_down"]:
		baseline.State = "off"
	case len(codes) > 0:
		baseline.State = "degraded"
	}
	overview := Overview{GeneratedAt: timeText(now), Profile: c.Profile, Baseline: baseline,
		Version: buildinfo.String()}
	day := 24 * time.Hour
	overview.Counters24h = overviewCounters{
		Requests: s.Requests24h.Sum(stats.Requests, day, now), Evaluated: s.Requests24h.Sum(stats.Evaluated, day, now),
		Blocked: s.Requests24h.Sum(stats.Blocked, day, now), WouldBlock: s.Requests24h.Sum(stats.WouldBlock, day, now),
		Incidents: s.Requests24h.Sum(stats.Incidents, day, now),
	}
	var lastDrop time.Time
	if s.events != nil {
		lastDrop = s.events.LastDropped()
	}
	// Rows the size cap deleted inside the window also make the counters
	// partial.
	if s.store != nil {
		if t := s.store.LastCapDeleted(); t.After(lastDrop) {
			lastDrop = t
		}
	}
	overview.Counters24h.Partial, overview.Counters24h.Since = counters24hCoverage(now, s.startedAt, lastDrop)
	overview.Series24h = &overviewSeries24h{
		Requests: s.Requests24h.Hourly(stats.Requests, now), Blocked: s.Requests24h.Hourly(stats.Blocked, now),
		WouldBlock: s.Requests24h.Hourly(stats.WouldBlock, now),
	}
	if p := s.Latency.Quantile(0.95, now); !math.IsNaN(p) {
		v := math.Round(p*1000) / 1000
		overview.Counters24h.P95OverheadMS = &v
	}
	overview.Rules = overviewRules{CRSVersion: buildinfo.CRSVersion}
	overview.GeoDB = newOverviewGeoDB(s.geoSource())
	overview.Servers = s.serversSummary(ctx)
	return overview
}

// serversSummary is the Server card of the overview, nil for none.
func (s *DashboardService) serversSummary(ctx context.Context) *servercheck.ServersSummary {
	m, ok, err := modules.Find[servercheck.HasServers](s.core.Services())
	if err != nil {
		ratelog.Error(s.log, "server card", "err", err)
	}
	if !ok {
		return nil
	}
	return m.ServersSummary(ctx)
}

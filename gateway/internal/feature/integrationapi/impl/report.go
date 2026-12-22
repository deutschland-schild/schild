package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// ---------------------------------------------------------------- website

// Website is the answer of getWebsite. It names no node, no server and no
// hint of the server.
type Website struct {
	ID    string   `json:"id"`
	Label string   `json:"label"`
	Hosts []string `json:"hosts"`
	// HostsTotal counts every host; Hosts lists at most 100.
	HostsTotal int    `json:"hosts_total"`
	Protection string `json:"protection"`
	// Status is ok, attention, disrupted or unknown, as the dashboard of
	// the operator shows it for this website. The reasons stay with the
	// operator: they name servers.
	Status      string `json:"status"`
	DataFrom    string `json:"data_from,omitempty"`
	GeneratedAt string `json:"generated_at"`
}

func (s *Server) getWebsite(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	now := s.now()
	pages, ok, _ := modules.Find[modules.Pages](s.core) // two are refused with their config
	if !ok {
		Problem(w, http.StatusNotFound, "not_found", "This gateway has no report on websites: it is built without the dashboard.")
		return
	}
	// Only its label, hosts, protection and status leave this API.
	d, ok := pages.WebsiteDetail(r.Context(), c.Website, now)
	if !ok {
		Problem(w, http.StatusNotFound, "not_found", "The website of this session is gone.")
		return
	}
	out := Website{ID: d.Website.ID, Label: text(d.Website.Label, 253), Hosts: []string{}, HostsTotal: d.Website.HostsTotal, Protection: d.Website.Protection,
		Status: d.Website.Status, GeneratedAt: ts(now)}
	for _, h := range d.Website.Hosts {
		out.Hosts = append(out.Hosts, text(h, contractapi.MaxHost))
	}
	if t := s.dataFrom(r.Context(), c.Website); !t.IsZero() {
		out.DataFrom = ts(t)
	}
	writeJSON(w, out)
}

// ---------------------------------------------------------------- report

// Kpi is one number of a report. Exact says how it is made (counted from
// every request, or an estimate); Partial says the range was not fully
// covered (a gap, a start of the gateway inside it, data_from).
type Kpi struct {
	Value       *float64 `json:"value"`
	Exact       bool     `json:"exact"`
	Partial     bool     `json:"partial"`
	Unavailable string   `json:"unavailable,omitempty"`
}

func kpi(v websites.KpiValue) Kpi {
	return Kpi{Value: v.Value, Exact: v.Exact, Partial: v.Partial, Unavailable: v.Unavailable}
}

// KpiSet are the numbers of one period.
type KpiSet struct {
	Visitors     Kpi `json:"visitors"`
	PageViews    Kpi `json:"page_views"`
	Requests     Kpi `json:"requests"`
	Stopped      Kpi `json:"stopped"`
	WouldBlock   Kpi `json:"would_block"`
	LatencyP95MS Kpi `json:"latency_p95_ms"`
	ErrorRate    Kpi `json:"error_rate"`
}

func kpiSet(k websites.KpiSet) *KpiSet {
	return &KpiSet{Visitors: kpi(k.Visitors), PageViews: kpi(k.PageViews), Requests: kpi(k.Requests), Stopped: kpi(k.Stopped),
		WouldBlock: kpi(k.WouldBlock), LatencyP95MS: kpi(k.LatencyP95MS), ErrorRate: kpi(k.ErrorRate)}
}

// Series is the main series of a report: one value per step, null where
// nothing was measured.
type Series struct {
	From       string     `json:"from"`
	StepS      int        `json:"step_s"`
	Requests   []*float64 `json:"requests"`
	Stopped    []*float64 `json:"stopped"`
	WouldBlock []*float64 `json:"would_block"`
	// Partial marks the points whose step was not fully covered.
	Partial []bool `json:"partial,omitempty"`
}

// Marker is something that happened on this website in the range.
type Marker struct {
	T     string `json:"t"`
	Until string `json:"until,omitempty"`
	// Kind is incident, wave_detected or wave_ended.
	Kind string `json:"kind"`
	// Count: incidents gathered in one marker (absent: one).
	Count int64 `json:"count,omitempty"`
	// Incident is the number of the incident, of the newest when several
	// are gathered; search listEvents with it.
	Incident string `json:"incident,omitempty"`
}

// ListEntry is one row of a top list.
type ListEntry struct {
	Key        string `json:"key"`
	Requests   int64  `json:"requests"`
	Stopped    int64  `json:"stopped"`
	WouldBlock int64  `json:"would_block"`
	// Error bounds an estimated count: the true number lies between
	// requests - error and requests.
	Error int64 `json:"error"`
}

type List struct {
	By      string      `json:"by"`
	Exact   bool        `json:"exact"`
	Partial bool        `json:"partial"`
	Items   []ListEntry `json:"items"`
	// Other sums what the list does not name.
	Other Counts `json:"other"`
	Total Counts `json:"total"`
	// Filtered: the filters of the report act on this list. False in a
	// report: its lists are of the whole website.
	Filtered bool `json:"filtered"`
	// Unavailable: why the list is empty (monitoring ring too short,
	// requests_off).
	Unavailable string `json:"unavailable,omitempty"`
}

type Counts struct {
	Requests   int64 `json:"requests"`
	Stopped    int64 `json:"stopped"`
	WouldBlock int64 `json:"would_block"`
}

// Report is the answer of getReport.
type Report struct {
	Website     string `json:"website"`
	GeneratedAt string `json:"generated_at"`
	From        string `json:"from"`
	To          string `json:"to"`
	// DataFromCut: the range began before the data of this website and
	// was cut to it.
	DataFromCut  bool     `json:"data_from_cut"`
	PreviousFrom string   `json:"previous_from,omitempty"`
	PreviousTo   string   `json:"previous_to,omitempty"`
	Filters      []string `json:"filters"`
	Current      *KpiSet  `json:"current"`
	// Previous is null without compare, and when the period before lies
	// before the data of this website.
	Previous *KpiSet  `json:"previous"`
	Series   *Series  `json:"series"`
	Markers  []Marker `json:"markers"`
	Lists    []List   `json:"lists"`
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	now := s.now()
	q := r.URL.Query()
	compare := q.Get("compare")
	if compare == "" {
		compare = "previous"
	}
	if compare != "previous" && compare != "none" {
		invalid(w, "compare", "previous or none")
		return
	}
	filters, ok := s.filters(w, r)
	if !ok {
		return
	}
	from, to, cut, ok := s.span(w, r, now)
	if !ok || s.monitoringOff(w) {
		return
	}
	key := reportKey(q, c.Website, compare, filters)
	if body, ok := s.cache.get(key, now); ok {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
		return
	}
	body, ok := s.buildReport(w, r, c.Website, compare, filters, from, to, cut, now)
	if !ok {
		return
	}
	s.cache.put(key, body, now)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// buildReport reads the report of a website from the monitoring rings and
// marshals it. ok is false when the query failed and the answer was written.
func (s *Server) buildReport(w http.ResponseWriter, r *http.Request, website, compare string, filters []string, from, to time.Time, cut bool, now time.Time) (body []byte, ok bool) {
	nodes := s.numbers()
	out := Report{Website: website, GeneratedAt: ts(now), From: ts(from), To: ts(to), DataFromCut: cut, Filters: filters, Markers: []Marker{}, Lists: []List{}}
	if out.Filters == nil {
		out.Filters = []string{}
	}
	if out.Current, ok = s.reportCurrent(w, nodes, website, filters, from, to, now); !ok {
		return nil, false
	}
	if compare == "previous" {
		out.Previous, out.PreviousFrom, out.PreviousTo = s.reportPrevious(r.Context(), w, nodes, website, filters, from, to, cut, now)
	}
	if out.Series, ok = s.reportSeries(w, nodes, website, filters, from, to, now); !ok {
		return nil, false
	}
	out.Markers = s.markers(r.Context(), website, from, to)
	for _, by := range reportDims {
		out.Lists = append(out.Lists, s.list(nodes, by, from, to, website, nil, 10, now))
	}
	body, err := json.Marshal(out)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "")
		return nil, false
	}
	return body, true
}

// reportCurrent reads the Kpis of the range. ok is false when the query
// failed and the answer was written.
func (s *Server) reportCurrent(w http.ResponseWriter, nodes monitoring.NodeView, website string, filters []string, from, to, now time.Time) (*KpiSet, bool) {
	cur, err := nodes.Kpis(website, from, to, filters, now)
	if err != nil {
		s.queryFailed(w, err)
		return nil, false
	}
	return kpiSet(cur), true
}

// reportPrevious reads the Kpis of the period before the range. It is nil
// without compare, and when the period before lies before the data of this
// website or the range was already cut to data_from.
func (s *Server) reportPrevious(ctx context.Context, w http.ResponseWriter, nodes monitoring.NodeView, website string, filters []string, from, to time.Time, cut bool, now time.Time) (prev *KpiSet, prevFrom, prevTo string) {
	span := to.Sub(from)
	pf, pt := from.Add(-span), from
	if df := s.dataFrom(ctx, website); !pf.Before(df) && !cut {
		p, err := nodes.Kpis(website, pf, pt, filters, now)
		if err != nil {
			s.queryFailed(w, err)
			return nil, "", ""
		}
		return kpiSet(p), ts(pf), ts(pt)
	}
	return nil, "", ""
}

// reportSeries reads the main series of a report. ok is false when the query
// failed and the answer was written.
func (s *Server) reportSeries(w http.ResponseWriter, nodes monitoring.NodeView, website string, filters []string, from, to, now time.Time) (*Series, bool) {
	sr, err := nodes.Series(monitoring.SeriesQuery{Metrics: []string{"traffic.requests:sum", "traffic.stopped:sum", "traffic.would_block:sum"},
		From: from, To: to, Resolution: "auto", Site: website, Filters: filters}, now)
	if err != nil {
		s.queryFailed(w, err)
		return nil, false
	}
	se := &Series{From: sr.From, StepS: sr.StepS * max(sr.BucketsPerPoint, 1), Partial: sr.Partial, Requests: []*float64{}, Stopped: []*float64{}, WouldBlock: []*float64{}}
	for _, x := range sr.Series {
		switch x.Metric {
		case "traffic.requests":
			se.Requests = x.Values
		case "traffic.stopped":
			se.Stopped = x.Values
		case "traffic.would_block":
			se.WouldBlock = x.Values
		}
	}
	return se, true
}

// list reads one top list of the website. A list that cannot be answered
// for this range says why and is empty: a report never fails for one list.
func (s *Server) list(nodes monitoring.NodeView, by string, from, to time.Time, website string, filters []string, top int, now time.Time) List {
	out := List{By: by, Items: []ListEntry{}, Filtered: len(filters) > 0}
	b, err := nodes.Breakdown(by, from, to, website, filters, top, now)
	if err != nil {
		switch {
		case errors.Is(err, monitoring.ErrFilterUnavailable):
			out.Unavailable = "needs_requests_of_48h"
		case errors.Is(err, monitoring.ErrRingBusy):
			out.Unavailable = "busy"
		default:
			out.Unavailable = "range"
		}
		return out
	}
	out.Exact, out.Partial = b.Exact, b.Partial
	out.Total = Counts(b.Total)
	out.Other = Counts(b.Other)
	out.Items = listEntries(b.Items, by)
	return out
}

// ---------------------------------------------------------------- breakdown

// Breakdown is the answer of getBreakdown.
type Breakdown struct {
	Website     string `json:"website"`
	GeneratedAt string `json:"generated_at"`
	From        string `json:"from"`
	To          string `json:"to"`
	DataFromCut bool   `json:"data_from_cut"`
	List        List   `json:"list"`
}

func (s *Server) getBreakdown(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	now := s.now()
	q := r.URL.Query()
	by := q.Get("by")
	if !slices.Contains(breakdownDims, by) {
		invalid(w, "by", "one of "+strings.Join(breakdownDims, ", "))
		return
	}
	top := 50
	if v := q.Get("top"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			invalid(w, "top", "1 to 100")
			return
		}
		top = n
	}
	filters, ok := s.filters(w, r)
	if !ok {
		return
	}
	from, to, cut, ok := s.span(w, r, now)
	if !ok || s.monitoringOff(w) {
		return
	}
	nodes := s.numbers()
	b, err := nodes.Breakdown(by, from, to, c.Website, filters, top, now)
	if err != nil {
		s.queryFailed(w, err)
		return
	}
	l := List{By: by, Exact: b.Exact, Partial: b.Partial, Items: []ListEntry{}, Total: Counts(b.Total), Other: Counts(b.Other), Filtered: len(filters) > 0}
	l.Items = listEntries(b.Items, by)
	writeJSON(w, Breakdown{Website: c.Website, GeneratedAt: ts(now), From: ts(from), To: ts(to), DataFromCut: cut, List: l})
}

// ---------------------------------------------------------------- realtime

// RealtimePoint is one minute.
type RealtimePoint struct {
	T          string `json:"t"`
	Requests   int64  `json:"requests"`
	Stopped    int64  `json:"stopped"`
	WouldBlock int64  `json:"would_block"`
	Visitors   *int64 `json:"visitors"`
	Partial    bool   `json:"partial"`
}

// Realtime is the answer of getRealtime: the last 30 minutes. Visitors
// count people (no recognised bots), requests count everything.
type Realtime struct {
	Website      string          `json:"website"`
	GeneratedAt  string          `json:"generated_at"`
	Visitors5m   *int64          `json:"visitors_5m"`
	Requests5m   int64           `json:"requests_5m"`
	Stopped5m    int64           `json:"stopped_5m"`
	WouldBlock5m int64           `json:"would_block_5m"`
	Points       []RealtimePoint `json:"points"`
}

func (s *Server) getRealtime(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	if s.monitoringOff(w) {
		return
	}
	now := s.now()
	nodes := s.numbers()
	rt, err := nodes.Realtime(c.Website, now)
	if err != nil {
		s.queryFailed(w, err)
		return
	}
	out := Realtime{Website: c.Website, GeneratedAt: ts(now), Points: []RealtimePoint{}}
	df := s.dataFrom(r.Context(), c.Website)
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
		out.Points = append(out.Points, RealtimePoint(p))
	}
	writeJSON(w, out)
}

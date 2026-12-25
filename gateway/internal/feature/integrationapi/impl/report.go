package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// The answers of this package are types of this API with a closed list of
// fields. No type of the dashboard or the agent API is served: those name
// nodes, servers and the websites a client touched besides this one.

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

// Kpi is one number of a report. Exact says how it is made (counted from
// every request, or an estimate); Partial says the range was not fully
// covered (a gap, a start of the gateway inside it, data_from).
type Kpi struct {
	Value       *float64 `json:"value"`
	Exact       bool     `json:"exact"`
	Partial     bool     `json:"partial"`
	Unavailable string   `json:"unavailable,omitempty"`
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
	Incident decisions.Incident `json:"incident,omitzero"`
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

type Counts struct {
	Requests   int64 `json:"requests"`
	Stopped    int64 `json:"stopped"`
	WouldBlock int64 `json:"would_block"`
}

// reportDims are the top lists a report carries.
var reportDims = []string{"path", "country", "status_class", "referrer", "browser", "os", "device", "ua_class", "bot_category", "rule"}

func (s *IntegrationAPIService) getReport(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	now := s.now()
	q := r.URL.Query()
	compare := q.Get("compare")
	if compare == "" {
		compare = "previous"
	}
	if compare != "previous" && compare != "none" {
		writeInvalidParameter(w, "compare", "previous or none")
		return
	}
	filters, ok := s.parseFilters(w, r)
	if !ok {
		return
	}
	from, to, cut, ok := s.parseRange(w, r, now)
	if !ok || s.refuseWithoutMonitoring(w) {
		return
	}
	key := reportKey(q, session.Website, compare, filters)
	if body, ok := s.reportCache.get(key, now); ok {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
		return
	}
	body, ok := s.buildReport(w, r, session.Website, compare, filters, from, to, cut, now)
	if !ok {
		return
	}
	s.reportCache.put(key, body, now)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// buildReport reads the report of a website from the monitoring rings and
// marshals it. ok is false when the query failed and the answer was written.
func (s *IntegrationAPIService) buildReport(w http.ResponseWriter, r *http.Request, website, compare string, filters []string, from, to time.Time, cut bool, now time.Time) (body []byte, ok bool) {
	nodes := s.monitoringNumbers
	out := Report{Website: website, GeneratedAt: formatTime(now), From: formatTime(from), To: formatTime(to), DataFromCut: cut, Filters: filters, Markers: []Marker{}, Lists: []List{}}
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
		out.Lists = append(out.Lists, s.topList(nodes, by, from, to, website, nil, 10, now))
	}
	body, err := json.Marshal(out)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "")
		return nil, false
	}
	return body, true
}

// reportCurrent reads the Kpis of the range. ok is false when the query
// failed and the answer was written.
func (s *IntegrationAPIService) reportCurrent(w http.ResponseWriter, nodes monitoring.NodeView, website string, filters []string, from, to, now time.Time) (*KpiSet, bool) {
	cur, err := nodes.Kpis(website, from, to, filters, now)
	if err != nil {
		s.writeQueryProblem(w, err)
		return nil, false
	}
	return kpiSet(cur), true
}

// reportPrevious reads the Kpis of the period before the range. It is nil
// without compare, and when the period before lies before the data of this
// website or the range was already cut to data_from.
func (s *IntegrationAPIService) reportPrevious(ctx context.Context, w http.ResponseWriter, nodes monitoring.NodeView, website string, filters []string, from, to time.Time, cut bool, now time.Time) (prev *KpiSet, prevFrom, prevTo string) {
	span := to.Sub(from)
	pf, pt := from.Add(-span), from
	if df := s.dataFrom(ctx, website); !pf.Before(df) && !cut {
		p, err := nodes.Kpis(website, pf, pt, filters, now)
		if err != nil {
			s.writeQueryProblem(w, err)
			return nil, "", ""
		}
		return kpiSet(p), formatTime(pf), formatTime(pt)
	}
	return nil, "", ""
}

// reportSeries reads the main series of a report. ok is false when the query
// failed and the answer was written.
func (s *IntegrationAPIService) reportSeries(w http.ResponseWriter, nodes monitoring.NodeView, website string, filters []string, from, to, now time.Time) (*Series, bool) {
	sr, err := nodes.Series(monitoring.SeriesQuery{Metrics: []string{"traffic.requests:sum", "traffic.stopped:sum", "traffic.would_block:sum"},
		From: from, To: to, Resolution: "auto", Site: website, Filters: filters}, now)
	if err != nil {
		s.writeQueryProblem(w, err)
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

// topList reads one top list of the website. A list that cannot be answered
// for this range says why and is empty: a report never fails for one list.
func (s *IntegrationAPIService) topList(nodes monitoring.NodeView, by string, from, to time.Time, website string, filters []string, top int, now time.Time) List {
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

// listEntries escapes the rows of a top list: keys of a path may be long,
// every other key is cut at 256 characters.
func listEntries(items []cm.TopEntry, by string) []ListEntry {
	maxKey := 256
	if by == "path" {
		maxKey = contractapi.MaxPath
	}
	out := make([]ListEntry, 0, len(items))
	for _, e := range items {
		out = append(out, ListEntry{Key: sanitize(e.Key, maxKey), Requests: e.Requests, Stopped: e.Stopped, WouldBlock: e.WouldBlock, Error: e.Error})
	}
	return out
}

// markerBudget is the number of incident markers of one range.
const markerBudget = 60

// markers are the incidents and waves of this website in a range. What
// holds for the whole gateway (restarts, changes of the configuration,
// blocks, gaps of the monitoring) is no marker here: it tells of the
// server and of other websites.
func (s *IntegrationAPIService) markers(ctx context.Context, website string, from, to time.Time) []Marker {
	out := []Marker{}
	if rows, err := stored_events.WaveEvents(ctx, s.store, website, from.UnixMilli(), to.UnixMilli(), 100); err == nil {
		for _, e := range rows {
			if e.Site != website {
				continue
			}
			m := Marker{T: formatTime(e.Time), Kind: "wave_ended"}
			if e.Type == events.DistributedDetected {
				m.Kind = "wave_detected"
			}
			out = append(out, m)
		}
	}
	bin := max(to.Sub(from)/markerBudget, time.Second)
	if bins, err := stored_events.IncidentBins(ctx, s.store, website, from, to, bin); err == nil {
		for _, b := range bins {
			m := Marker{T: formatTime(b.Last), Kind: "incident"}
			if b.N > 1 {
				m.T, m.Until, m.Count = formatTime(b.Start), formatTime(b.End), b.N
			}
			if b.Incident.WellFormed() {
				m.Incident = b.Incident
			}
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b Marker) int { return strings.Compare(a.T, b.T) })
	return out
}

func kpi(v websites.KpiValue) Kpi {
	return Kpi{Value: v.Value, Exact: v.Exact, Partial: v.Partial, Unavailable: v.Unavailable}
}

func kpiSet(k websites.KpiSet) *KpiSet {
	return &KpiSet{Visitors: kpi(k.Visitors), PageViews: kpi(k.PageViews), Requests: kpi(k.Requests), Stopped: kpi(k.Stopped),
		WouldBlock: kpi(k.WouldBlock), LatencyP95MS: kpi(k.LatencyP95MS), ErrorRate: kpi(k.ErrorRate)}
}

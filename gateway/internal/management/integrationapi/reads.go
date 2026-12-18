package integrationapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/events"
	contract "github.com/deutschland-schild/schild/contract/integration"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// The answers of this file are types of this API with a closed list of
// fields. No type of the dashboard or the agent API is served: those name
// nodes, servers and the websites a client touched besides this one.

// text escapes text an attacker or a customer wrote (contractapi.Sanitize).
func text(s string, max int) string { return contractapi.Sanitize(s, max) }

func invalid(w http.ResponseWriter, param, detail string) {
	Problem(w, http.StatusBadRequest, "invalid", param+": "+detail)
}

// DataFromKey is the store row with the time from which a website's data is
// answered, per website id: a host that moved to another customer does not
// show the events of the one before. Set on the host (`schild portal
// data-from`).
const DataFromKey = "integration_data_from_v1"

// dataFrom returns the earliest time this API answers for a website; the
// zero time for no bound.
func (s *Server) dataFrom(ctx context.Context, website string) time.Time {
	raw, err := s.St.Get(ctx, DataFromKey)
	if err != nil {
		return time.Time{}
	}
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil {
		return time.Time{}
	}
	t, _ := time.Parse("2006-01-02T15:04:05Z", m[website])
	return t
}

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
	d, ok := s.Website(r.Context(), c.Website, now)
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

// ---------------------------------------------------------------- ranges

var rangeRe = regexp.MustCompile(`^([1-9][0-9]{0,2})(h|d)$`)

// maxRange is the longest range of a report: what the rings keep at most.
const maxRange = 90 * 24 * time.Hour

// span reads range (e.g. 24h, 7d; default 24h) or from and to (RFC 3339).
// The end is cut to now and the start to the website's data_from.
func (s *Server) span(w http.ResponseWriter, r *http.Request, now time.Time) (from, to time.Time, clamped bool, ok bool) {
	q := r.URL.Query()
	rg, f, t := q.Get("range"), q.Get("from"), q.Get("to")
	switch {
	case rg != "" && (f != "" || t != ""):
		invalid(w, "range", "name range, or from and to, not both")
		return
	case f != "" || t != "":
		var err error
		if from, err = time.Parse(time.RFC3339, f); err != nil {
			invalid(w, "from", "RFC 3339 time, with to")
			return
		}
		if to, err = time.Parse(time.RFC3339, t); err != nil {
			invalid(w, "to", "RFC 3339 time, with from")
			return
		}
		from, to = from.UTC(), to.UTC()
	default:
		if rg == "" {
			rg = "24h"
		}
		m := rangeRe.FindStringSubmatch(rg)
		if m == nil {
			invalid(w, "range", "a number of hours or days, e.g. 24h, 7d, 30d")
			return
		}
		n, _ := strconv.Atoi(m[1])
		d := time.Duration(n) * time.Hour
		if m[2] == "d" {
			d *= 24
		}
		to = now
		from = to.Add(-d)
	}
	if to.After(now) {
		to = now
	}
	if !from.Before(to) || to.Sub(from) > maxRange {
		invalid(w, "range", "the range is positive and at most 90 days")
		return
	}
	if df := s.dataFrom(r.Context(), callerOf(r).session.Website); from.Before(df) {
		from, clamped = df, true
		if !from.Before(to) {
			invalid(w, "range", "the range ends before the data of this website begins (data_from of getWebsite)")
			return
		}
	}
	return from, to, clamped, true
}

// filterDims are the dimensions a report may be filtered by: a closed list
// without the client address and without the website.
var filterDims = []string{"path", "country", "asn", "net_class", "ua_class", "method", "status_class", "referrer", "browser", "os", "device", "bot_category", "rule", "user_agent"}

// breakdownDims are the lists of getBreakdown: the same list.
var breakdownDims = filterDims

// reportDims are the top lists a report carries.
var reportDims = []string{"path", "country", "status_class", "referrer", "browser", "os", "device", "ua_class", "bot_category", "rule"}

func (s *Server) filters(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	fs := r.URL.Query()["filter"]
	if len(fs) > 2 {
		invalid(w, "filter", "at most 2 filters")
		return nil, false
	}
	for _, f := range fs {
		d, v, ok := strings.Cut(f, ":")
		if !ok || v == "" || len(v) > 512 || !slices.Contains(filterDims, d) {
			invalid(w, "filter", "dimension:value, dimension one of "+strings.Join(filterDims, ", "))
			return nil, false
		}
	}
	return fs, true
}

func (s *Server) monitoringOff(w http.ResponseWriter) bool {
	if s.Monitor == nil {
		Problem(w, http.StatusConflict, "monitoring_off", "This gateway keeps no numbers (monitoring.enabled: false).")
		return true
	}
	return false
}

func (s *Server) queryFailed(w http.ResponseWriter, err error) {
	var inv *monitoring.ErrInvalid
	switch {
	case errors.As(err, &inv):
		invalid(w, inv.Param, inv.Msg)
	case errors.Is(err, cm.ErrTooManyPoints):
		invalid(w, "range", "too many points for this range")
	case errors.Is(err, monitoring.ErrFilterUnavailable):
		Problem(w, http.StatusConflict, "filter_unavailable", "This filter is answered from the single requests of the last 48 hours only. Choose a shorter range or drop a filter.")
	case errors.Is(err, monitoring.ErrRingBusy):
		w.Header().Set("Retry-After", "2")
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Another query of the single requests is running. Try again in a moment.")
	default:
		if s.Log != nil {
			s.Log.Warn("integration API: query failed", "err", err)
		}
		Problem(w, http.StatusInternalServerError, "internal", "")
	}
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

// List is one top list.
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

// Counts of requests.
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

type cacheEntry struct {
	at   time.Time
	body []byte
}

// reportCache answers a report asked again within contract.ReportCache from
// memory, per website and query. The key holds the website of the session.
type reportCache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}

func (c *reportCache) get(key string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || now.Sub(e.at) >= contract.ReportCache || now.Before(e.at) {
		return nil, false
	}
	return e.body, true
}

func (c *reportCache) put(key string, body []byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]cacheEntry{}
	}
	if len(c.m) >= 2048 {
		for k, e := range c.m {
			if now.Sub(e.at) >= contract.ReportCache {
				delete(c.m, k)
			}
		}
		if len(c.m) >= 2048 {
			c.m = map[string]cacheEntry{}
		}
	}
	c.m[key] = cacheEntry{at: now, body: body}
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
	// A range up to now moves with every call: its key is the range as
	// asked, so the report is answered from memory for its cache time.
	q.Del("compare")
	q.Del("filter")
	key := strings.Join([]string{c.Website, q.Encode(), compare, strings.Join(filters, "\x00")}, "\x01")
	if body, ok := s.cache.get(key, now); ok {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
		return
	}
	nodes, err := s.Monitor.Nodes("")
	if err != nil {
		s.queryFailed(w, err)
		return
	}
	out := Report{Website: c.Website, GeneratedAt: ts(now), From: ts(from), To: ts(to), DataFromCut: cut, Filters: filters, Markers: []Marker{}, Lists: []List{}}
	if out.Filters == nil {
		out.Filters = []string{}
	}
	cur, err := nodes.Kpis(c.Website, from, to, filters, now)
	if err != nil {
		s.queryFailed(w, err)
		return
	}
	out.Current = kpiSet(cur)
	if compare == "previous" {
		span := to.Sub(from)
		pf, pt := from.Add(-span), from
		if df := s.dataFrom(r.Context(), c.Website); !pf.Before(df) && !cut {
			prev, err := nodes.Kpis(c.Website, pf, pt, filters, now)
			if err != nil {
				s.queryFailed(w, err)
				return
			}
			out.Previous, out.PreviousFrom, out.PreviousTo = kpiSet(prev), ts(pf), ts(pt)
		}
	}
	sr, err := nodes.Series(monitoring.SeriesQuery{Metrics: []string{"traffic.requests:sum", "traffic.stopped:sum", "traffic.would_block:sum"},
		From: from, To: to, Resolution: "auto", Site: c.Website, Filters: filters}, now)
	if err != nil {
		s.queryFailed(w, err)
		return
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
	out.Series = se
	out.Markers = s.markers(r.Context(), c.Website, from, to)
	for _, by := range reportDims {
		out.Lists = append(out.Lists, s.list(nodes, by, from, to, c.Website, nil, 10, now))
	}
	body, err := json.Marshal(out)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "")
		return
	}
	s.cache.put(key, body, now)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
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
	maxKey := 256
	if by == "path" {
		maxKey = contractapi.MaxPath
	}
	for _, e := range b.Items {
		out.Items = append(out.Items, ListEntry{Key: text(e.Key, maxKey), Requests: e.Requests, Stopped: e.Stopped, WouldBlock: e.WouldBlock, Error: e.Error})
	}
	return out
}

var incidentRe = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)

// markerBudget is the number of incident markers of one range.
const markerBudget = 60

// markers are the incidents and waves of this website in a range. What
// holds for the whole gateway (restarts, changes of the configuration,
// blocks, gaps of the monitoring) is no marker here: it tells of the
// server and of other websites.
func (s *Server) markers(ctx context.Context, website string, from, to time.Time) []Marker {
	out := []Marker{}
	if rows, err := s.St.WaveEvents(ctx, website, from.UnixMilli(), to.UnixMilli(), 100); err == nil {
		for _, e := range rows {
			if e.Site != website {
				continue
			}
			m := Marker{T: ts(e.Time), Kind: "wave_ended"}
			if e.Type == events.DistributedDetected {
				m.Kind = "wave_detected"
			}
			out = append(out, m)
		}
	}
	bin := max(to.Sub(from)/markerBudget, time.Second)
	if bins, err := s.St.IncidentBins(ctx, website, from, to, bin); err == nil {
		for _, b := range bins {
			m := Marker{T: ts(b.Last), Kind: "incident"}
			if b.N > 1 {
				m.T, m.Until, m.Count = ts(b.Start), ts(b.End), b.N
			}
			if incidentRe.MatchString(b.Incident) {
				m.Incident = b.Incident
			}
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b Marker) int { return strings.Compare(a.T, b.T) })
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
	nodes, err := s.Monitor.Nodes("")
	if err != nil {
		s.queryFailed(w, err)
		return
	}
	b, err := nodes.Breakdown(by, from, to, c.Website, filters, top, now)
	if err != nil {
		s.queryFailed(w, err)
		return
	}
	l := List{By: by, Exact: b.Exact, Partial: b.Partial, Items: []ListEntry{}, Total: Counts(b.Total), Other: Counts(b.Other), Filtered: len(filters) > 0}
	maxKey := 256
	if by == "path" {
		maxKey = contractapi.MaxPath
	}
	for _, e := range b.Items {
		l.Items = append(l.Items, ListEntry{Key: text(e.Key, maxKey), Requests: e.Requests, Stopped: e.Stopped, WouldBlock: e.WouldBlock, Error: e.Error})
	}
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
	nodes, err := s.Monitor.Nodes("")
	if err != nil {
		s.queryFailed(w, err)
		return
	}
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

// ---------------------------------------------------------------- events

// eventTypes are the events a session reads: what happened to requests of
// its website. Changes of the gateway, of rules and of other websites are
// no events here.
var eventTypes = map[string]string{
	events.RequestEvaluated:   "request",
	events.RequestBlocked:     "block",
	events.RequestUnblocked:   "unblock",
	events.BehaviourTriggered: "behaviour",
	events.RateLimitExceeded:  "rate_limit",
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	countryRe = regexp.MustCompile(`^[A-Z]{2}$`)
	outcomes  = map[string]bool{"passed": true, "blocked": true, "would_block": true}
	netClass  = map[string]bool{"residential": true, "mobile": true, "cgnat": true, "hosting": true, "business": true, "education": true,
		"government": true, "tor": true, "vpn": true, "proxy": true, "unknown": true}
)

// Client of an event. Address is set only in a session with addresses full,
// and only while the gateway still keeps it (retention.raw_ip_days).
type Client struct {
	Network   string `json:"network,omitempty"`
	Pseudonym string `json:"pseudonym,omitempty"`
	Address   string `json:"address,omitempty"`
	Country   string `json:"country,omitempty"`
	ASN       uint32 `json:"asn,omitempty"`
	ASOrg     string `json:"as_org,omitempty"`
	NetClass  string `json:"net_class,omitempty"`
}

// Match is a rule that matched (getEvent only).
type Match struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Message    string `json:"message,omitempty"`
	Severity   string `json:"severity,omitempty"`
	// Exception says whether createException takes this rule: yes, or why
	// not (local_rule: a rule of the operator; not_crs: no detection rule).
	Exception string `json:"exception"`
}

// Event is one event of the website.
type Event struct {
	ID   string `json:"id"`
	Time string `json:"time"`
	// Kind is request, block, unblock, behaviour or rate_limit.
	Kind             string   `json:"kind"`
	Outcome          string   `json:"outcome,omitempty"`
	WouldBlockReason string   `json:"would_block_reason,omitempty"`
	Client           Client   `json:"client"`
	Method           string   `json:"method,omitempty"`
	Host             string   `json:"host,omitempty"`
	Path             string   `json:"path,omitempty"`
	UserAgent        string   `json:"user_agent,omitempty"`
	Status           int      `json:"status,omitempty"`
	Score            int      `json:"score,omitempty"`
	Rules            []string `json:"rules"`
	Incident         string   `json:"incident,omitempty"`
	Summary          string   `json:"summary,omitempty"`
	Matches          []Match  `json:"matches,omitempty"`
}

// EventPage is the answer of listEvents.
type EventPage struct {
	Items      []Event `json:"items"`
	NextCursor *string `json:"next_cursor"`
	// ScanCapped: the gateway read as many rows as one call may and found
	// fewer items than asked for; continue with next_cursor.
	ScanCapped bool `json:"scan_capped"`
}

type eventBody struct {
	Data struct {
		Client struct {
			Geo struct {
				Country  string `json:"country"`
				ASN      uint32 `json:"asn"`
				ASOrg    string `json:"as_org"`
				NetClass string `json:"net_class"`
			} `json:"geo"`
		} `json:"client"`
		Rules []struct {
			ID         int    `json:"id"`
			Repository string `json:"repository"`
			Msg        string `json:"msg"`
			Severity   string `json:"severity"`
		} `json:"rules"`
		WouldBlockReason string `json:"would_block_reason"`
	} `json:"data"`
}

func (s *Server) event(c *contract.Claims, e *store.EventRow, detail bool) Event {
	out := Event{ID: e.ID, Time: ts(e.Time), Kind: eventTypes[e.Type], Score: e.Score, Rules: []string{}}
	if outcomes[e.Outcome] {
		out.Outcome = e.Outcome
	}
	out.Client = s.client(c, e.IP)
	if e.Method != "" && len(e.Method) <= 16 && strings.ToUpper(e.Method) == e.Method {
		out.Method = text(e.Method, 16)
	}
	out.Host = text(e.Host, contractapi.MaxHost)
	out.Path = text(e.Path, contractapi.MaxPath)
	out.UserAgent = text(e.UA, contractapi.MaxUserAgent)
	if e.Status >= 100 && e.Status <= 599 {
		out.Status = e.Status
	}
	for _, r := range e.Rules {
		if len(out.Rules) < 128 && len(r) <= 32 {
			out.Rules = append(out.Rules, text(r, 32))
		}
	}
	if incidentRe.MatchString(e.Incident) {
		out.Incident = e.Incident
	}
	if out.Kind != "request" && e.Summary != "" {
		out.Summary = text(e.Summary, 300)
	}
	var b eventBody
	if json.Unmarshal(e.Body, &b) != nil {
		return out
	}
	g := b.Data.Client.Geo
	if countryRe.MatchString(g.Country) {
		nc := g.NetClass
		if !netClass[nc] {
			nc = "unknown"
		}
		out.Client.Country, out.Client.ASN, out.Client.ASOrg, out.Client.NetClass = g.Country, g.ASN, text(g.ASOrg, 256), nc
	}
	if out.Outcome == "would_block" && out.Kind == "request" && slices.Contains(events.WouldBlockReasons, b.Data.WouldBlockReason) {
		out.WouldBlockReason = b.Data.WouldBlockReason
	}
	if detail {
		for _, m := range b.Data.Rules {
			if len(out.Matches) == 128 {
				break
			}
			repo := m.Repository
			if repo != "crs" && repo != "local" && repo != "crowdsec" {
				continue
			}
			id := strconv.Itoa(m.ID)
			x := Match{ID: id, Repository: repo, Message: text(m.Msg, contractapi.MaxRuleMsg), Severity: text(m.Severity, 16), Exception: "yes"}
			switch {
			case repo == "local":
				// A rule of the operator: its text is the operator's.
				x.Exception, x.Message = "local_rule", ""
			case repo != "crs" || !contractapi.ExceptionRuleID(contractapi.ExceptionCRS, id):
				x.Exception = "not_crs"
			}
			out.Matches = append(out.Matches, x)
		}
	}
	return out
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	q := r.URL.Query()
	now := s.now()
	to := now
	var err error
	if v := q.Get("to"); v != "" {
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			invalid(w, "to", "RFC 3339 time")
			return
		}
	}
	from := to.Add(-contract.EventWindow)
	if v := q.Get("from"); v != "" {
		if from, err = time.Parse(time.RFC3339, v); err != nil {
			invalid(w, "from", "RFC 3339 time")
			return
		}
	}
	if !from.Before(to) || to.Sub(from) > contract.EventWindow {
		invalid(w, "from", "to - from is positive and at most 24 h")
		return
	}
	if df := s.dataFrom(r.Context(), c.Website); from.Before(df) {
		from = df
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > contract.MaxRows {
			invalid(w, "limit", "1 to 200")
			return
		}
		limit = n
	}
	kind, outcome, incident := q.Get("kind"), q.Get("outcome"), q.Get("incident")
	if kind != "" && !slices.Contains([]string{"request", "block", "unblock", "behaviour", "rate_limit"}, kind) {
		invalid(w, "kind", "request, block, unblock, behaviour or rate_limit")
		return
	}
	if outcome != "" && !outcomes[outcome] {
		invalid(w, "outcome", "passed, blocked or would_block")
		return
	}
	if incident != "" && !incidentRe.MatchString(incident) {
		invalid(w, "incident", "an incident number as the block page shows it, e.g. K7QM-2D4X")
		return
	}
	var bms, seq int64
	if cur := q.Get("cursor"); cur != "" {
		a, b, ok := strings.Cut(cur, "_")
		bms, err = strconv.ParseInt(a, 10, 64)
		var err2 error
		seq, err2 = strconv.ParseInt(b, 10, 64)
		if !ok || err != nil || err2 != nil || bms <= 0 || len(cur) > 64 {
			invalid(w, "cursor", "the next_cursor of the page before")
			return
		}
	}
	page := EventPage{Items: []Event{}}
	if !from.Before(to) {
		writeJSON(w, page)
		return
	}
	scanned, more := 0, false
	for {
		chunk := min(1000, contractapi.MaxScanRows-scanned)
		// The website is part of the query: no row of another website is
		// read, so none can be counted, timed or answered.
		rows, err := s.St.EventsInRange(r.Context(), from, to, c.Website, bms, seq, chunk)
		if err != nil {
			Problem(w, http.StatusInternalServerError, "internal", "")
			return
		}
		full := false
		for _, e := range rows {
			scanned++
			bms, seq = e.Time.UnixMilli(), e.Seq
			k, shown := eventTypes[e.Type]
			if !shown || e.Site != c.Website {
				continue
			}
			if (kind == "" || k == kind) && (outcome == "" || e.Outcome == outcome) && (incident == "" || e.Incident == incident) {
				page.Items = append(page.Items, s.event(c, e, false))
				if full = len(page.Items) == limit; full {
					break
				}
			}
		}
		if full {
			more = true
			break
		}
		if len(rows) < chunk {
			break
		}
		if scanned >= contractapi.MaxScanRows {
			more, page.ScanCapped = true, true
			break
		}
	}
	if more {
		cur := strconv.FormatInt(bms, 10) + "_" + strconv.FormatInt(seq, 10)
		page.NextCursor = &cur
	}
	writeJSON(w, page)
}

// ownEvent returns an event of the session's website. An id of another
// website, of an event that is no event of this API, of an event before the
// website's data_from and an id nobody knows are the same: nil.
func (s *Server) ownEvent(ctx context.Context, c *contract.Claims, id string) *store.EventRow {
	if !uuidRe.MatchString(id) {
		return nil
	}
	e, err := s.St.GetEvent(ctx, id)
	if err != nil || e.Site != c.Website {
		return nil
	}
	if _, shown := eventTypes[e.Type]; !shown {
		return nil
	}
	if e.Time.Before(s.dataFrom(ctx, c.Website)) {
		return nil
	}
	return e
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	e := s.ownEvent(r.Context(), c, r.PathValue("event"))
	if e == nil {
		Problem(w, http.StatusNotFound, "not_found", "No such event of this website.")
		return
	}
	writeJSON(w, s.event(c, e, true))
}

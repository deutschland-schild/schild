package impl

import (
	"math"
	"net/http"
	"sort"
	"strconv"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// alertRange reads from, to and top of the alert operations; detections
// come from the monitoring rings over the whole range (up to 14 d).
func (s *DashboardService) alertRange(q *query) (time.Time, time.Time, int) {
	now := s.now()
	from, to := q.time("from"), q.time("to")
	if to.IsZero() || to.After(now) {
		to = now
	}
	if from.IsZero() {
		from = to.Add(-24 * time.Hour)
	}
	if !from.Before(to) {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/from", Detail: "from muss vor to liegen"})
	}
	top := 20
	if v := q.r.URL.Query().Get("top"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 64 {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/top", Detail: "1 bis 64"})
		} else {
			top = n
		}
	}
	return from, to, top
}

// ringPart returns the part of [from, to) inside the ring's window.
func (s *DashboardService) ringPart(from, to time.Time) (time.Time, bool) {
	if s.requestRing == nil {
		return time.Time{}, false
	}
	lo, _ := s.requestRing.Window(s.now())
	if o := s.requestRing.Oldest(); !o.IsZero() && o.After(lo) {
		lo = o
	}
	if !lo.Before(to) {
		return time.Time{}, false
	}
	return maxTime(from, lo), true
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func ratio(a, b float64) float64 {
	if b <= 0 {
		return 0
	}
	return math.Min(1, a/b)
}

// ringAlerts reads the alert statistics of the ring's part of [from, to)
// and its start as ring_from; nil when the range lies outside the window.
func (s *DashboardService) ringAlerts(w http.ResponseWriter, r *http.Request, site string, from, to time.Time) (*reqring.AlertStats, *string) {
	rf, ok := s.ringPart(from, to)
	if !ok {
		return nil, nil
	}
	st, err := s.requestRing.Alerts(r.Context(), site, rf, to)
	if err != nil {
		s.ringFailed(w, err)
		return nil, nil
	}
	f := timeText(rf)
	return st, &f
}

// withUnlistedRules joins the rules the request ring saw but the rings do
// not list yet (the current minute is not written) with the ring's counts.
func withUnlistedRules(items []cm.TopEntry, st *reqring.AlertStats) []cm.TopEntry {
	if st == nil {
		return items
	}
	listed := map[string]bool{}
	for _, e := range items {
		listed[e.Key] = true
	}
	for id, rs := range st.Rules {
		if !listed[id] {
			items = append(items, cm.TopEntry{Key: id, Requests: round(rs.Detections), Stopped: round(rs.Blocked), WouldBlock: round(rs.WouldBlock)})
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Requests > items[j].Requests })
	return items
}

// rulePages lists the pages of a rule alert with the ring's counters for
// the page's requests, strongest detection count first (top 20).
func rulePages(st *reqring.AlertStats, rule string) []cr.RulePage {
	pages := []cr.RulePage{}
	rs := st.Rules[rule]
	if rs == nil {
		return pages
	}
	for key, d := range rs.Pages {
		p := st.Pages[key]
		_, path := reqring.SplitPageKey(key)
		rp := cr.RulePage{Path: path, Detections: round(d)}
		if p != nil {
			rp.Requests = round(p.Requests)
			rp.Rate = ratio(d, p.Requests)
		}
		pages = append(pages, rp)
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].Detections > pages[j].Detections })
	if len(pages) > 20 {
		pages = pages[:20]
	}
	return pages
}

// ruleClients counts the visitors a rule hit: alert-only sessions are
// separated from visitors the rule saw "in session" (normal behaviour).
func ruleClients(st *reqring.AlertStats, rule string) cr.RuleClients {
	var c cr.RuleClients
	rs := st.Rules[rule]
	if rs == nil {
		return c
	}
	for v := range rs.Visitors {
		vs := st.Visitors[v]
		if vs == nil {
			continue
		}
		c.Hit++
		if vs.Alerts >= vs.Requests {
			c.AlertOnly++
		} else if vs.NormalFor(rule) {
			c.InSession++
		}
	}
	return c
}

// ruleAlert builds one rule alert item; st is nil outside the ring window.
func ruleAlert(e cm.TopEntry, st *reqring.AlertStats, hints map[string]bool) cr.RuleAlert {
	ra := cr.RuleAlert{RuleID: e.Key, Detections: e.Requests, Blocked: e.Stopped, WouldBlock: e.WouldBlock, Error: e.Error, Pages: []cr.RulePage{},
		PossibleFalsePositive: hints[e.Key]}
	if st != nil {
		ra.Pages = rulePages(st, e.Key)
		ra.Clients = ruleClients(st, e.Key)
	}
	return ra
}

func (s *DashboardService) getRuleAlerts(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	site := s.siteParam(q)
	from, to, top := s.alertRange(q)
	if q.failed(w) || s.monitoringOff(w) {
		return
	}
	now := s.now()
	bd, err := s.monitor.Group().Breakdown("rule", from, to, site, nil, 64, now)
	if err != nil {
		s.monitoringFailed(w, err)
		return
	}
	out := cr.RuleAlerts{From: timeText(from), To: timeText(to), Site: site, Resolution: bd.Resolution, Items: []cr.RuleAlert{}}
	var st *reqring.AlertStats
	hints := map[string]bool{}
	if st, out.RingFrom = s.ringAlerts(w, r, site, from, to); st != nil {
		for _, h := range s.hintsOf(r.Context(), st) {
			hints[h.RuleID] = true
		}
	}
	for _, e := range withUnlistedRules(bd.Items, st) {
		out.Items = append(out.Items, ruleAlert(e, st, hints))
		if len(out.Items) == top {
			break
		}
	}
	writeJSON(w, 200, out)
}

func round(v float64) int64 { return int64(math.Round(v)) }

// pageRingAgg merges the ring's page statistics of one path, restricted to
// host site ("" matches every host of the page).
func pageRingAgg(st *reqring.AlertStats, site, path string) *reqring.PageStats {
	var agg *reqring.PageStats
	for key, p := range st.Pages {
		if ps, kp := reqring.SplitPageKey(key); kp != path || (site != "" && ps != site) {
			continue
		}
		if agg == nil {
			c := *p
			c.Rules = map[string]float64{}
			for k, v := range p.Rules {
				c.Rules[k] = v
			}
			agg = &c
			continue
		}
		agg.Requests += p.Requests
		agg.ObserveFollowedBy2xx += p.ObserveFollowedBy2xx
		for i := range agg.Status {
			agg.Status[i] += p.Status[i]
		}
		for i := range agg.Hist {
			agg.Hist[i] += p.Hist[i]
		}
		for k, v := range p.Rules {
			agg.Rules[k] += v
		}
	}
	return agg
}

// applyPageStats copies the ring's page statistics into the alert item.
func applyPageStats(pa *cr.PageAlert, agg *reqring.PageStats) {
	if agg == nil {
		return
	}
	pa.Status = &cr.StatusClasses{S1xx: round(agg.Status[0]), S2xx: round(agg.Status[1]), S3xx: round(agg.Status[2]), S4xx: round(agg.Status[3]), S5xx: round(agg.Status[4])}
	if p95, ok := agg.P95(); ok {
		pa.LatencyP95MS = &p95
	}
	o := round(agg.ObserveFollowedBy2xx)
	pa.ObserveFollowedBy2xx = &o
	pa.Review = o > 0
	for k, v := range agg.Rules {
		pa.Rules = append(pa.Rules, cr.RuleCount{RuleID: k, Detections: round(v)})
	}
	sort.Slice(pa.Rules, func(i, j int) bool { return pa.Rules[i].Detections > pa.Rules[j].Detections })
	if len(pa.Rules) > 10 {
		pa.Rules = pa.Rules[:10]
	}
}

// extraPageEntries adds the pages the request ring saw but the monitoring
// rings do not list yet.
func extraPageEntries(items []cm.TopEntry, st *reqring.AlertStats) []cm.TopEntry {
	if st == nil {
		return items
	}
	listed := map[string]bool{}
	for _, e := range items {
		listed[e.Key] = true
	}
	extra := map[string]*cm.TopEntry{}
	for key, p := range st.Pages {
		_, path := reqring.SplitPageKey(key)
		if listed[path] || p.Detections == 0 {
			continue
		}
		e := extra[path]
		if e == nil {
			e = &cm.TopEntry{Key: path}
			extra[path] = e
		}
		e.Requests += round(p.Requests)
		e.Detections += round(p.Detections)
		e.Stopped += round(p.Blocked)
		e.WouldBlock += round(p.WouldBlock)
	}
	for _, e := range extra {
		items = append(items, *e)
	}
	return items
}

// pageAlert builds one page alert item; st is nil outside the ring window.
func pageAlert(e cm.TopEntry, st *reqring.AlertStats, site string) cr.PageAlert {
	pa := cr.PageAlert{Path: e.Key, Requests: e.Requests, Detections: e.Detections, Rate: ratio(float64(e.Detections), float64(e.Requests)),
		Blocked: e.Stopped, WouldBlock: e.WouldBlock, Error: e.Error}
	if st != nil {
		applyPageStats(&pa, pageRingAgg(st, site, e.Key))
	}
	return pa
}

func (s *DashboardService) getPageAlerts(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	site := s.siteParam(q)
	from, to, top := s.alertRange(q)
	if q.failed(w) || s.monitoringOff(w) {
		return
	}
	now := s.now()
	bd, err := s.monitor.Group().Breakdown("path", from, to, site, nil, 100, now)
	if err != nil {
		s.monitoringFailed(w, err)
		return
	}
	out := cr.PageAlerts{From: timeText(from), To: timeText(to), Site: site, Resolution: bd.Resolution, Items: []cr.PageAlert{}}
	st, ringFrom := s.ringAlerts(w, r, site, from, to)
	out.RingFrom = ringFrom
	for _, e := range extraPageEntries(bd.Items, st) {
		pa := pageAlert(e, st, site)
		if pa.Detections == 0 && !pa.Review {
			continue // pages without alerts are the traffic view's
		}
		out.Items = append(out.Items, pa)
		if len(out.Items) == top {
			break
		}
	}
	sort.SliceStable(out.Items, func(i, j int) bool { return out.Items[i].Rate > out.Items[j].Rate })
	writeJSON(w, 200, out)
}

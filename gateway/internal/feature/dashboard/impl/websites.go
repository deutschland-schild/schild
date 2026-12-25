package impl

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// v0.5 (FEAT-04): the website-first dashboard - listWebsites, getWebsite, the
// website overview (KPIs, Echtzeit, annotations, Letzte Alarme).

func (s *DashboardService) websiteRoutes(a func(string, http.HandlerFunc)) {
	a("GET "+apiPrefix+"/websites", s.listWebsites)
	a("GET "+apiPrefix+"/websites/{website}", s.getWebsite)
	a("GET "+apiPrefix+"/websites/{website}/kpis", s.getWebsiteKpis)
	a("GET "+apiPrefix+"/websites/{website}/realtime", s.getWebsiteRealtime)
	a("GET "+apiPrefix+"/websites/{website}/annotations", s.listAnnotations)
	a("GET "+apiPrefix+"/websites/{website}/alerts", s.listAlerts)
	a("GET "+apiPrefix+"/incidents", s.listIncidents)
	a("GET "+apiPrefix+"/agent-api", s.getAgentAPI)
	a("PUT "+apiPrefix+"/agent-api", s.asOperation("setAgentAPI", s.setAgentAPI))
	a("GET "+apiPrefix+"/agent-api/calls", s.listAgentCalls)
	// The request ring (FEAT-11); without it every operation answers 409
	// requests_off, so the UI can tell "not here" from "not found".
	s.requestRoutes(a)
}

func requestsOff(w http.ResponseWriter, _ *http.Request) {
	problem(w, http.StatusConflict, "requests_off", "Schild hebt die einzelnen Anfragen auf diesem Server nicht auf (Anfrage-Speicher aus).", nil)
}

// tracked reports whether a website has numbers of its own.
func (s *DashboardService) tracked(w websites.Website) bool {
	if s.monitor == nil {
		return w.Tracked
	}
	return s.monitor.Tracked(w.ID)
}

var websiteIDPattern = regexp.MustCompile(`^(_any|(_|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(_|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))*)$`)

// siteParam reads the site filter: a website id of this gateway ("" none).
func (s *DashboardService) siteParam(q *query) string {
	v := q.r.URL.Query().Get("site")
	if v == "" {
		return ""
	}
	if _, ok := s.runningWebsites().Website(v); !ok || len(v) > 253 {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/site", Detail: "keine Website dieses Servers"})
		return ""
	}
	return v
}

// website reads the {website} path parameter; 404 when unknown.
func (s *DashboardService) website(w http.ResponseWriter, r *http.Request) (websites.Website, bool) {
	id := r.PathValue("website")
	ws, ok := s.runningWebsites().Website(id)
	if !ok || !websiteIDPattern.MatchString(id) {
		problem(w, http.StatusNotFound, "not_found", "Diese Website gibt es auf diesem Server nicht.", nil)
		return websites.Website{}, false
	}
	return ws, true
}

// SitesAffected lists the websites the client of ip touched in the 24 h
// up to t (the incident's or event's own time, inclusive), the event's own
// website first. Nothing after t counts (FEAT-04 fix round 1, finding B.4.4 d:
// the window reached one minute past t, so the first incident of a scan
// named websites attacked only afterwards).
func (s *DashboardService) SitesAffected(ctx context.Context, ip, own string, t time.Time) *websites.SitesAffected {
	if ip == "" {
		return nil
	}
	v := s.runningWebsites()
	list, n, err := stored_events.SitesOfIP(ctx, s.store, ip, t.Add(-24*time.Hour), t.Add(time.Millisecond), 64)
	if err != nil {
		return nil
	}
	out := &websites.SitesAffected{Sites: []string{}, Total: max(v.SeenBySchild(), 1)}
	if own != "" {
		out.Sites = append(out.Sites, own)
	}
	sort.Strings(list)
	for _, x := range list {
		if x != own && len(out.Sites) < 32 {
			out.Sites = append(out.Sites, x)
		}
	}
	out.Count = n
	if own != "" && !contains(list, own) {
		out.Count++
	}
	if out.Count == 0 {
		return nil
	}
	out.Total = max(out.Total, min(out.Count, 500))
	return out
}

func contains(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// serverState is this gateway for the status rules and runs_on.
func (s *DashboardService) serverState(now time.Time) (websites.Server, websites.ServerHealth) {
	node := s.core.Settings.NodeName
	// The nodes of a group often have the same node_name.
	if s.group != nil {
		if member := s.group.Records(); member != nil {
			node = member.Name()
		}
	}
	state := "ok"
	if !s.hotPath.Ready() {
		state = websites.ReasonNotReady
	}
	gs := baselineOf(s.reasons(now), false)
	hints := []cm.HealthHint{}
	if s.monitor != nil {
		hints = append(hints, s.monitor.ServerHints(now)...)
	}
	srv := websites.Server{Node: node, State: state, Baseline: gs, Hints: []websites.Hint{}}
	for _, h := range hints {
		srv.Hints = append(srv.Hints, websites.Hint{Code: h.Code, Level: h.Level, Object: h.Object})
	}
	if len(hints) > 32 {
		hints = hints[:32]
	}
	return srv, websites.ServerHealth{Node: node, This: true, Status: websites.ServerStatus(srv), Baseline: gs, Hints: hints}
}

// baselineOf is the baseline protection of the reasons of the overview: off
// without the WAF, degraded with any other reason, else active. withoutCRS
// leaves the state of the CRS of the gateway out: for a website that sets
// its own (FEAT-02, FEAT-04).
func baselineOf(codes []string, withoutCRS bool) string {
	gs := "active"
	for _, c := range codes {
		switch {
		case c == "waf_down":
			return "off"
		case withoutCRS && (c == "crs_off" || c == "crs_detect"):
		default:
			gs = "degraded"
		}
	}
	return gs
}

// ownCRSState is the state a website sets itself for the CRS in the Caddyfile,
// when it is in force (FEAT-02, FEAT-04, contracts/website-scope.md section 4): none
// without one, and none while the gateway has the CRS off, which no website brings
// back.
func (s *DashboardService) ownCRSState(website string) rules.State {
	if state, _ := waf.CRSInForce(s.wafRules); state == rules.StateOff {
		return rules.State{}
	}
	return s.runningWebsites().Rules[website].CRS
}

func (s *DashboardService) summary(source string, w websites.Website, srv websites.Server, health websites.ServerHealth, now time.Time, group map[string]*monitoring.TrafficNow) websites.Summary {
	tracked := s.tracked(w)
	out := websites.Summary{ID: w.ID, Label: w.Label, Hosts: w.Hosts, HostsTotal: len(w.Hosts), Source: source, Protection: w.Protection, Tracked: tracked,
		RunsOn: []websites.ServerHealth{health}}
	if out.Hosts == nil {
		out.Hosts = []string{}
	}
	if len(out.Hosts) > websites.MaxHostsListed {
		out.Hosts = out.Hosts[:websites.MaxHostsListed]
	}
	in := websites.StatusInput{Protection: w.Protection, Tracked: tracked, Monitoring: s.monitor != nil, Servers: []websites.Server{srv}}
	// A website with a state of the CRS of its own: its status says that
	// state, and the state of the gateway does not count for it. runs_on
	// stays what the server is.
	if own := s.ownCRSState(w.ID); !own.IsZero() {
		in.CRSState = own.String()
		in.Servers[0].Baseline = baselineOf(s.reasons(now), true)
	}
	if s.monitor != nil && tracked {
		n := s.monitor.Site(w.ID, now)
		switch {
		case n.HasData:
			out.Now = n.Now
			win := n.Window
			in.Traffic = &win
		case now.Sub(s.monitor.Started()) >= websites.WindowS*time.Second:
			// No request for this website since schild started, and the
			// status window lies after that start: that is a quiet website,
			// not an unknown one. Before, every quiet website read "unknown"
			// after a restart until its next visitor.
			in.Traffic = &websites.Traffic{}
		}
		for _, h := range n.Hints {
			in.SiteHints = append(in.SiteHints, websites.Hint{Code: h.Code, Level: h.Level, Object: h.Object})
		}
		// In a group the numbers shown are those of every node; the status
		// above stays this server's, as runs_on says.
		if group != nil {
			out.Now = group[w.ID]
			if out.Now == nil && in.Traffic != nil {
				out.Now = &monitoring.TrafficNow{WindowS: 60}
			}
		}
	}
	st := websites.Status(in)
	out.Status, out.Reasons = st.Status, st.Reasons
	if len(out.Reasons) > 64 {
		out.Reasons = out.Reasons[:64]
	}
	return out
}

// groupSitesNow are the last 60 s of every website over the nodes of a
// group; nil on a single gateway.
func (s *DashboardService) groupSitesNow(now time.Time) map[string]*monitoring.TrafficNow {
	if s.monitor == nil {
		return nil
	}
	return s.monitor.GroupSitesNow(now)
}

// WebsiteList is listWebsites (also the agent API).
func (s *DashboardService) WebsiteList(now time.Time) websites.List {
	v := s.runningWebsites()
	srv, health := s.serverState(now)
	out := websites.List{GeneratedAt: timeText(now), Node: srv.Node, Server: &health, Websites: []websites.Summary{}}
	group := s.groupSitesNow(now)
	untracked := 0
	for _, w := range v.Websites {
		if w.Protection != websites.Unprotected && !s.tracked(w) {
			untracked++
		}
	}
	for _, w := range v.Websites {
		if len(out.Websites) == 500 {
			break
		}
		out.Websites = append(out.Websites, s.summary(v.Source, w, srv, health, now, group))
	}
	if untracked > 0 {
		o := &websites.Other{Websites: untracked}
		if s.monitor != nil {
			if sn := s.monitor.Site(websites.OtherSite, now); sn.HasData {
				o.Now = sn.Now
			}
		}
		out.Other = o
	}
	return out
}

// WebsiteDetail is getWebsite (also the agent API); ok false for an
// unknown id.
func (s *DashboardService) WebsiteDetail(ctx context.Context, id string, now time.Time) (websites.Detail, bool) {
	v := s.runningWebsites()
	w, ok := v.Website(id)
	if !ok {
		return websites.Detail{}, false
	}
	srv, health := s.serverState(now)
	d := websites.Detail{GeneratedAt: timeText(now), Website: s.summary(v.Source, w, srv, health, now, s.groupSitesNow(now))}
	if s.monitor != nil && s.monitor.Tracked(w.ID) {
		if tc, cov, err := s.monitor.Group().TotalsCovered(id, now.Add(-24*time.Hour), now, now); err == nil && tc != nil {
			d.Traffic24h = tc
			d.Traffic24hPartial = cov.Partial
			if !cov.Since.IsZero() {
				d.Traffic24hSince = timeText(cov.Since)
			}
		}
	}
	if n, err := stored_events.CountIncidents(ctx, s.store, now.Add(-24*time.Hour), now.Add(time.Second), id); err == nil {
		d.Incidents24h = n
	}
	return d, true
}

func (s *DashboardService) listWebsites(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.WebsiteList(s.now()))
}

func (s *DashboardService) getWebsite(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.website(w, r); !ok {
		return
	}
	d, _ := s.WebsiteDetail(r.Context(), r.PathValue("website"), s.now())
	writeJSON(w, 200, d)
}

func (s *DashboardService) monitoringOff(w http.ResponseWriter) bool {
	if s.monitor == nil {
		problem(w, http.StatusConflict, "monitoring_off", "Die Auslastungsanzeige ist ausgeschaltet (monitoring.enabled: false).", nil)
		return true
	}
	return false
}

func (s *DashboardService) monitoringFailed(w http.ResponseWriter, err error) {
	var inv *monitoring.ErrInvalid
	switch {
	case errors.As(err, &inv):
		invalid(w, inv.Msg, dashboard.FieldError{Pointer: "#/query/" + inv.Param, Detail: inv.Msg})
	case errors.Is(err, monitoring.ErrFilterUnavailable):
		problem(w, http.StatusConflict, "filter_unavailable", s.monitor.FilterUnavailableText(),
			[]dashboard.FieldError{{Pointer: "#/query/filter", Detail: "braucht die Einzelanfragen"}})
	case errors.Is(err, monitoring.ErrRingBusy):
		problem(w, http.StatusTooManyRequests, "rate_limited", "Eine andere Abfrage der Einzelanfragen läuft gerade. Versuch es gleich noch einmal.", nil)
	case errors.Is(err, monitoring.ErrUnknownSite):
		problem(w, http.StatusNotFound, "not_found", "Diese Website gibt es auf diesem Server nicht.", nil)
	default:
		s.internal(w, err)
	}
}

func (s *DashboardService) getWebsiteKpis(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.website(w, r)
	if !ok {
		return
	}
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	if from.IsZero() {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/from", Detail: "Pflichtfeld"})
	}
	if to.IsZero() {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/to", Detail: "Pflichtfeld"})
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/from", Detail: "from muss vor to liegen"})
	}
	if q.failed(w) || s.monitoringOff(w) {
		return
	}
	filters := r.URL.Query()["filter"]
	now := s.now()
	span := to.Sub(from)
	// node: every node of a group (absent, all) or one of them.
	nodes, err := s.monitor.Nodes(r.URL.Query().Get("node"))
	if err != nil {
		s.monitoringFailed(w, err)
		return
	}
	cur, err := nodes.Kpis(ws.ID, from, to, filters, now)
	if err != nil {
		s.monitoringFailed(w, err)
		return
	}
	prev, err := nodes.Kpis(ws.ID, from.Add(-span), from, filters, now)
	if err != nil {
		s.monitoringFailed(w, err)
		return
	}
	out := websites.Kpis{Site: ws.ID, From: timeText(from), To: timeText(to), PreviousFrom: timeText(from.Add(-span)), PreviousTo: timeText(from), Source: nodes.KpisSource(filters, from, to, now), Current: cur, Previous: prev,
		Cluster: nodes.Scope(from, to, now)}
	if len(filters) > 0 {
		out.Filters = filters
	}
	writeJSON(w, 200, out)
}

func (s *DashboardService) getWebsiteRealtime(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.website(w, r)
	if !ok || s.monitoringOff(w) {
		return
	}
	nodes, err := s.monitor.Nodes(r.URL.Query().Get("node"))
	if err != nil {
		s.monitoringFailed(w, err)
		return
	}
	now := s.now()
	out, err := nodes.Realtime(ws.ID, now)
	if err != nil {
		s.monitoringFailed(w, err)
		return
	}
	out.Cluster = nodes.Scope(now.Add(-30*time.Minute), now, now)
	writeJSON(w, 200, out)
}

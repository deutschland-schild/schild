package impl

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/bots"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// v0.5 (FEAT-11, FEAT-07): queryRequests, getRequestContext and getBotOverview
// for agents. Visitor keys are re-keyed as p1- pseudonyms with the
// gateway-local key; host, path and referrer are untrusted text
// (Sanitize'd). The client address is the one the ring holds.
// No bulk export: at most 1 h and 10000 records per call.

// Agent bounds of the ring operations.
const (
	maxRequestWindow   = time.Hour
	maxRequestScan     = 10000
	maxContextRequests = 200
	maxContextStrip    = 61
)

var (
	ruleIDPattern      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,32}$`)
	countryCodePattern = regexp.MustCompile(`^[A-Z]{2}$`)
)

func (s *AgentAPIService) queryRequests(w http.ResponseWriter, r *http.Request) {
	from, to, ok := parseTimeRange(w, r, maxRequestWindow)
	if !ok {
		return
	}
	limit, ok := parseLimit(w, r)
	if !ok {
		return
	}
	site, ok := s.parseWebsite(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := reqring.AnyFilter()
	f.Site = site
	if v := q.Get("rule"); v != "" {
		if !ruleIDPattern.MatchString(v) {
			writeInvalidParameter(w, "rule", "rule id")
			return
		}
		f.Rule = v
	}
	if v := q.Get("outcome"); v != "" {
		if f.Outcome = indexOf(cr.Outcomes, v); f.Outcome < 0 {
			writeInvalidParameter(w, "outcome", "RequestOutcome")
			return
		}
	}
	if v := q.Get("status_class"); v != "" {
		if len(v) != 3 || v[1:] != "xx" || v[0] < '1' || v[0] > '5' {
			writeInvalidParameter(w, "status_class", "1xx to 5xx")
			return
		}
		f.StatusClass = int(v[0] - '0')
	}
	if v := q.Get("country"); v != "" {
		if !countryCodePattern.MatchString(v) {
			writeInvalidParameter(w, "country", "two upper-case letters")
			return
		}
		f.Country = v
	}
	if v := q.Get("bot_category"); v != "" {
		if f.BotCategory = indexOf(cm.BotCategories, v); f.BotCategory < 0 {
			writeInvalidParameter(w, "bot_category", "BotCategory")
			return
		}
	}
	if f.IP, ok = parseAddress(w, r); !ok {
		return
	}
	if v := q.Get("verification"); v != "" {
		i := indexOf(bots.Verifications, v)
		if i < 0 {
			writeInvalidParameter(w, "verification", "BotVerification")
			return
		}
		f.Verif = i + 1
	}
	cur := q.Get("cursor")
	if len(cur) > 256 {
		writeInvalidParameter(w, "cursor", "bad cursor")
		return
	}
	if s.refuseWithoutRequests(w) {
		return
	}
	p, err := s.requests.Query(r.Context(), reqring.QueryParams{From: from, To: to, Filter: f, Cursor: cur, Limit: limit, MaxWindow: maxRequestWindow,
		MaxScan: maxRequestScan}, s.now())
	if err != nil {
		s.writeRequestsProblem(w, err)
		return
	}
	out := contractapi.RequestPage{From: p.From, To: p.To, Items: []contractapi.Request{}, NextCursor: p.NextCursor, Scanned: p.Scanned,
		ScanCapped: p.ScanCapped, SampleRate: p.SampleRate}
	for _, x := range p.Items {
		out.Items = append(out.Items, s.agentRequest(x))
	}
	writeJSON(w, out)
}

func (s *AgentAPIService) getRequestContext(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("event_id")
	if !uuidPattern.MatchString(id) {
		writeProblem(w, http.StatusNotFound, "not_found", "No such event.")
		return
	}
	if s.refuseWithoutRequests(w) {
		return
	}
	e, err := stored_events.GetEvent(r.Context(), s.store, id)
	if err != nil || e == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No such event.")
		return
	}
	c, err := s.requests.Context(r.Context(), id, e.Time, s.now())
	if err != nil {
		s.writeRequestsProblem(w, err)
		return
	}
	out := contractapi.RequestContext{EventID: c.EventID, State: c.State, From: c.From, To: c.To, VisitorRequests: []contractapi.Request{},
		Truncated: c.Truncated, SiteStrip: []contractapi.StripPoint{}}
	if c.Anchor != nil {
		a := s.agentRequest(*c.Anchor)
		out.Anchor = &a
	}
	for _, x := range c.VisitorRequests {
		if len(out.VisitorRequests) == maxContextRequests {
			out.Truncated = true
			break
		}
		out.VisitorRequests = append(out.VisitorRequests, s.agentRequest(x))
	}
	if v := c.VisitorSummary; v != nil {
		out.VisitorSummary = &contractapi.VisitorSummary{Requests: v.Requests, PageViews: v.PageViews, Status2xx: v.Status2xx, Alerts: v.Alerts, Pattern: v.Pattern}
	}
	if c.State != "expired" {
		from, _ := time.Parse(time.RFC3339Nano, c.From)
		to, _ := time.Parse(time.RFC3339Nano, c.To)
		site := e.Site
		if c.Anchor != nil {
			site = c.Anchor.Site
		}
		if s.runningWebsites != nil {
			if _, ok := s.runningWebsites().Website(site); !ok {
				site = ""
			}
		}
		for _, p := range s.monitor.Group().Strip(site, from, to) {
			if len(out.SiteStrip) == maxContextStrip {
				break
			}
			out.SiteStrip = append(out.SiteStrip, contractapi.StripPoint{T: p.T, Requests: p.Requests, Stopped: p.Stopped, WouldBlock: p.WouldBlock, Detections: p.Detections})
		}
		if s.pages != nil {
			if sa := s.pages.SitesAffected(r.Context(), e.IP, e.Site, e.Time); sa != nil {
				out.SitesAffected = &contractapi.SitesAffected{Sites: sa.Sites, Count: sa.Count, Total: sa.Total}
			}
		}
	}
	writeJSON(w, out)
}

func (s *AgentAPIService) getBotOverview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := s.now()
	to := now
	var from time.Time // default: 24 h before to
	var err error
	if v := q.Get("to"); v != "" {
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			writeInvalidParameter(w, "to", "RFC 3339 time")
			return
		}
	}
	if v := q.Get("from"); v != "" {
		if from, err = time.Parse(time.RFC3339, v); err != nil {
			writeInvalidParameter(w, "from", "RFC 3339 time")
			return
		}
	} else {
		from = to.Add(-24 * time.Hour)
	}
	if !from.Before(to) {
		writeInvalidParameter(w, "from", "from must be before to")
		return
	}
	site, ok := s.parseWebsite(w, r)
	if !ok || s.refuseWithoutRequests(w) {
		return
	}
	if lo, _ := s.requests.Window(now); from.Before(lo) {
		from = lo
	}
	o, err := s.requests.BotOverview(r.Context(), s.botDirectory, site, from, to)
	if err != nil {
		s.writeRequestsProblem(w, err)
		return
	}
	writeJSON(w, o)
}

// maxHintWindow bounds listAgentFalsePositiveHints: the request ring keeps 48 h.
const maxHintWindow = 48 * time.Hour

func (s *AgentAPIService) listHints(w http.ResponseWriter, r *http.Request) {
	if s.refuseWithoutRequests(w) {
		return
	}
	from, to, ok := parseTimeRange(w, r, maxHintWindow)
	if !ok {
		return
	}
	site, ok := s.parseWebsite(w, r)
	if !ok {
		return
	}
	if s.pages == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "This gateway has no hints: it is built without the dashboard.")
		return
	}
	out, err := s.pages.FalsePositivesPage(r.Context(), site, from, to)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "The request ring could not be read.")
		return
	}
	writeJSON(w, out)
}

// agentRequest re-keys and sanitises one record.
func (s *AgentAPIService) agentRequest(x cr.Record) contractapi.Request {
	return contractapi.Request{T: x.T, Site: x.Site, Host: contractapi.Sanitize(x.Host, 253), Path: contractapi.Sanitize(x.Path, 512),
		PathKind: x.PathKind, Method: x.Method, Status: x.Status, Outcome: x.Outcome, AnomalyScore: x.AnomalyScore, Rules: x.Rules,
		EventID: x.EventID, Country: x.Country, ASN: x.ASN, NetClass: x.NetClass, Browser: x.Browser, OS: x.OS, Device: x.Device,
		Bot: x.Bot, BotCategory: x.BotCategory, Verification: x.Verification, Referrer: contractapi.Sanitize(x.Referrer, 253),
		DurationMS: x.DurationMS, BytesOut: x.BytesOut, PageView: x.PageView, Visitor: contractapi.VisitorPseudonym(s.pseudonymKey, x.Visitor), IP: address(x.IP)}
}

func indexOf(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

func (s *AgentAPIService) refuseWithoutRequests(w http.ResponseWriter) bool {
	if s.requests == nil {
		writeProblem(w, http.StatusConflict, "requests_off", "The request ring (monitoring.requests) is not running on this gateway.")
		return true
	}
	return false
}

func (s *AgentAPIService) writeRequestsProblem(w http.ResponseWriter, err error) {
	var inv *reqring.ErrInvalid
	switch {
	case errors.As(err, &inv):
		writeInvalidParameter(w, inv.Param, inv.Msg)
	case errors.Is(err, reqring.ErrBusy), errors.Is(err, context.DeadlineExceeded):
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Another request ring query is running; try again shortly.")
	default:
		writeProblem(w, http.StatusInternalServerError, "internal", "")
	}
}

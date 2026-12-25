package impl

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
)

// v0.5 (FEAT-11, FEAT-07): the tag `requests` - single requests of the request
// ring, Kontext around an event, the bot overview and the alert statistics
// per rule and page with "möglicher Fehlalarm" hints.

func (s *DashboardService) requestRoutes(a func(string, http.HandlerFunc)) {
	a("GET "+apiPrefix+"/requests", s.queryRequests)
	a("GET "+apiPrefix+"/requests/context/{event_id}", s.getRequestContext)
	a("GET "+apiPrefix+"/requests/bots", s.getBotOverview)
	a("GET "+apiPrefix+"/requests/alerts/rules", s.getRuleAlerts)
	a("GET "+apiPrefix+"/requests/alerts/pages", s.getPageAlerts)
	a("GET "+apiPrefix+"/requests/alerts/hints", s.listFalsePositiveHints)
}

// ringOff answers 409 requests_off without a ring.
func (s *DashboardService) ringOff(w http.ResponseWriter) bool {
	if s.requestRing == nil {
		requestsOff(w, nil)
		return true
	}
	return false
}

// ringFailed maps errors of the ring.
func (s *DashboardService) ringFailed(w http.ResponseWriter, err error) {
	var inv *reqring.ErrInvalid
	switch {
	case errors.As(err, &inv):
		invalid(w, inv.Msg, dashboard.FieldError{Pointer: "#/query/" + inv.Param, Detail: inv.Msg})
	case errors.Is(err, reqring.ErrBusy), errors.Is(err, context.DeadlineExceeded):
		problem(w, http.StatusTooManyRequests, "rate_limited", "Eine andere Abfrage der Einzelanfragen läuft gerade. Versuch es gleich noch einmal.", nil)
	default:
		s.internal(w, err)
	}
}

var (
	ruleIDPattern              = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,32}$`)
	noControlCharactersPattern = regexp.MustCompile(`^[^\x00-\x1f\x7f]*$`)
	botIDPattern               = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)
)

func indexOf(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

// ringFilter reads the queryRequests filters.
func (s *DashboardService) ringFilter(q *query) reqring.Filter {
	f := reqring.AnyFilter()
	f.Site = s.siteParam(q)
	f.Path = q.str("path", 512, noControlCharactersPattern)
	f.Rule = q.str("rule", 32, ruleIDPattern)
	if v := q.enum("outcome", cr.Outcomes...); v != "" {
		f.Outcome = indexOf(cr.Outcomes, v)
	}
	if v := q.enum("status_class", "1xx", "2xx", "3xx", "4xx", "5xx"); v != "" {
		f.StatusClass = int(v[0] - '0')
	}
	f.Country = q.str("country", 2, countryPattern)
	if v := q.enum("bot_category", cm.BotCategories...); v != "" {
		f.BotCategory = indexOf(cm.BotCategories, v)
	}
	if v := q.str("bot", 48, botIDPattern); v != "" {
		f.Bot = 1 << 20 // unknown bot: matches nothing
		if dir := s.botDirectory(); dir != nil {
			if id, ok := dir.BotID(v); ok {
				f.Bot = int(id)
			}
		}
	}
	if v := q.enum("verification", bots.Verifications...); v != "" {
		f.Verif = indexOf(bots.Verifications, v) + 1
	}
	if v := q.r.URL.Query().Get("visitor"); v != "" {
		vk, ok := reqring.ParseVisitor(v)
		if !ok {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/visitor", Detail: "ungültiger Besucher-Schlüssel"})
		}
		f.Visitor = vk
	}
	if v := q.r.URL.Query().Get("ip"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/ip", Detail: "ungültige Adresse"})
		}
		f.IP = a.Unmap().WithZone("")
	}
	f.UserAgent = strings.ToLower(q.str("user_agent", 1024, noControlCharactersPattern))
	return f
}

func (s *DashboardService) queryRequests(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	if from.IsZero() {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/from", Detail: "Pflichtfeld"})
	}
	if to.IsZero() {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/to", Detail: "Pflichtfeld"})
	}
	f := s.ringFilter(q)
	limit := q.limit()
	cur := q.r.URL.Query().Get("cursor")
	if len(cur) > 256 {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
	}
	if q.failed(w) || s.ringOff(w) {
		return
	}
	qp := reqring.QueryParams{From: from, To: to, Filter: f, Cursor: cur, Limit: limit}
	if f.IP.IsValid() || f.UserAgent != "" { // FEAT-11: one client, over the whole ring
		qp.MaxWindow = (cr.MaxKeepHours + 1) * time.Hour
		if lo, _ := s.requestRing.Window(s.now()); qp.From.Before(lo) && lo.Before(qp.To) {
			qp.From = lo
		}
	}
	p, err := s.requestRing.Query(r.Context(), qp, s.now())
	if err != nil {
		s.ringFailed(w, err)
		return
	}
	writeJSON(w, 200, p)
}

// requestContext builds getRequestContext for an event (shared with the
// agent API through the dashboard server): the ring's context plus the
// site strip of the monitoring 10 s ring and sites_affected.
func (s *DashboardService) requestContext(ctx context.Context, eventID string) (cr.Context, int, error) {
	e, err := stored_events.GetEvent(ctx, s.store, eventID)
	if err != nil || e == nil {
		return cr.Context{}, http.StatusNotFound, errors.New("not found")
	}
	c, err := s.requestRing.Context(ctx, eventID, e.Time, s.now())
	if err != nil {
		return cr.Context{}, 0, err
	}
	if c.State != "expired" {
		from, _ := time.Parse(time.RFC3339Nano, c.From)
		to, _ := time.Parse(time.RFC3339Nano, c.To)
		site := e.Site
		if c.Anchor != nil {
			site = c.Anchor.Site
		}
		if _, ok := s.runningWebsites().Website(site); !ok {
			site = ""
		}
		c.SiteStrip = s.monitor.Group().Strip(site, from, to)
		if sa := s.SitesAffected(ctx, e.IP, e.Site, e.Time); sa != nil {
			c.SitesAffected = &cr.SitesAffected{Sites: sa.Sites, Count: sa.Count, Total: sa.Total}
		}
	}
	return c, 0, nil
}

func (s *DashboardService) getRequestContext(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("event_id")
	if !uuidPattern.MatchString(id) {
		problem(w, http.StatusNotFound, "not_found", "Dieses Ereignis gibt es nicht.", nil)
		return
	}
	if s.ringOff(w) {
		return
	}
	c, status, err := s.requestContext(r.Context(), id)
	if status == http.StatusNotFound {
		problem(w, http.StatusNotFound, "not_found", "Dieses Ereignis gibt es nicht (mehr).", nil)
		return
	}
	if err != nil {
		s.ringFailed(w, err)
		return
	}
	writeJSON(w, 200, c)
}

// ringRange reads from and to, defaulting to the last 24 h, clamped to
// the ring's window.
func (s *DashboardService) ringRange(q *query) (time.Time, time.Time) {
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
	if s.requestRing != nil {
		if lo, _ := s.requestRing.Window(now); from.Before(lo) {
			from = lo
		}
	}
	return from, to
}

func (s *DashboardService) getBotOverview(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	site := s.siteParam(q)
	from, to := s.ringRange(q)
	if q.failed(w) || s.ringOff(w) {
		return
	}
	o, err := s.requestRing.BotOverview(r.Context(), s.botDirectory(), site, from, to)
	if err != nil {
		s.ringFailed(w, err)
		return
	}
	writeJSON(w, 200, o)
}

// botDirectory returns the bot directory (nil interface without one).
func (s *DashboardService) botDirectory() reqring.BotDirectory {
	if s.bots == nil {
		return nil
	}
	return s.bots
}

// Thresholds of a "möglicher Fehlalarm": at least fpMinClients visitors hit
// by the rule on the page, and at least fpShare of them otherwise normal
// visitors (page views, 2xx answers, a browser, no alert of another rule).
const (
	fpMinClients = 3
	fpShare      = 0.6
)

func (s *DashboardService) listFalsePositiveHints(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	site := s.siteParam(q)
	from, to := s.ringRange(q)
	if q.failed(w) || s.ringOff(w) {
		return
	}
	st, err := s.requestRing.Alerts(r.Context(), site, from, to)
	if err != nil {
		s.ringFailed(w, err)
		return
	}
	hints := s.hintsOf(r.Context(), st)
	if site == "" || from.Before(s.now().Add(-23*time.Hour)) {
		s.falsePositives.store(site, hints, s.now())
	}
	writeJSON(w, 200, cr.FalsePositiveHintList{From: timeText(from), To: timeText(to), Items: hints})
}

// falsePositiveHints is listFalsePositiveHints for the agent API (ADR-0006).
func (s *DashboardService) falsePositiveHints(ctx context.Context, site string, from, to time.Time) (cr.FalsePositiveHintList, error) {
	st, err := s.requestRing.Alerts(ctx, site, from, to)
	if err != nil {
		return cr.FalsePositiveHintList{}, err
	}
	return cr.FalsePositiveHintList{From: timeText(from), To: timeText(to), Items: s.hintsOf(ctx, st)}, nil
}

// hintsOf derives the hints of an alert scan.
func (s *DashboardService) hintsOf(ctx context.Context, st *reqring.AlertStats) []cr.FalsePositiveHint {
	out := []cr.FalsePositiveHint{}
	if st == nil {
		return out
	}
	v := s.runningWebsites()
	for key, p := range st.Pages {
		site, path := reqring.SplitPageKey(key)
		for rule, vis := range p.AlertVisitors {
			if len(vis) < fpMinClients {
				continue
			}
			if _, err := strconv.Atoi(rule); err != nil {
				continue // ctl:ruleRemove* needs a numeric id
			}
			inSession := 0
			for vk := range vis {
				if vs := st.Visitors[vk]; vs != nil && vs.NormalFor(rule) {
					inSession++
				}
			}
			if float64(inSession) < fpShare*float64(len(vis)) {
				continue
			}
			target := s.targetOf(ctx, p.SampleEvents[rule], rule)
			ex, err := exceptionFor(v, site, rule, path, target, localRuleID(site, rule, path))
			if err != nil {
				ex, err = exceptionFor(v, site, rule, path, "", localRuleID(site, rule, path))
				target = ""
				if err != nil {
					continue
				}
			}
			h := cr.FalsePositiveHint{RuleID: rule, Path: path, Target: target, Detections: round(p.Rules[rule]), ClientsHit: int64(len(vis)),
				ClientsInSession: int64(inSession), Since: reqring.FormatMs(p.AlertFirst[rule]), Site: site, Exception: ex}
			if h.Detections < 1 {
				h.Detections = 1
			}
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ClientsInSession != out[j].ClientsInSession {
			return out[i].ClientsInSession > out[j].ClientsInSession
		}
		return out[i].RuleID+out[i].Path < out[j].RuleID+out[j].Path
	})
	if len(out) > cr.MaxFalsePositives {
		out = out[:cr.MaxFalsePositives]
	}
	return out
}

// localRuleID is a stable id for a suggested local rule (1000000 to
// 9999999, outside the CRS range).
func localRuleID(site, rule, path string) int64 {
	h := fnv.New32a()
	h.Write([]byte(site + "\x00" + rule + "\x00" + path))
	return 1_000_000 + int64(h.Sum32()%9_000_000)
}

var targetPattern = regexp.MustCompile(`^[A-Z_]+(:[^\x00-\x1F\x7F]{1,200})?$`)

// targetOf returns the matched variable of rule as the sample events
// record it (match_shape.location, e.g. ARGS:comment) when they agree; ""
// otherwise (the exception then removes the rule on the page).
func (s *DashboardService) targetOf(ctx context.Context, evs [][16]byte, rule string) string {
	id, _ := strconv.Atoi(rule)
	target := ""
	for _, ev := range evs {
		e, err := stored_events.GetEvent(ctx, s.store, reqring.FormatUUIDBytes(ev))
		if err != nil || e == nil {
			continue
		}
		var b struct {
			Data struct {
				Rules []struct {
					ID         int `json:"id"`
					MatchShape *struct {
						Location string `json:"location"`
					} `json:"match_shape"`
				} `json:"rules"`
			} `json:"data"`
		}
		if json.Unmarshal(e.Body, &b) != nil {
			continue
		}
		for _, m := range b.Data.Rules {
			if m.ID != id || m.MatchShape == nil || m.MatchShape.Location == "" {
				continue
			}
			loc := m.MatchShape.Location
			if !targetPattern.MatchString(loc) || len(loc) > 256 {
				return ""
			}
			if target != "" && target != loc {
				return "" // the events disagree: no field
			}
			target = loc
		}
	}
	return target
}

// falsePositiveCache keeps the hints of the last 24 h per website for
// AlertItem.possible_false_positive (refreshed in the background).
type falsePositiveCache struct {
	mu      sync.Mutex
	entries map[string]cachedFalsePositives
	running map[string]bool
}

type cachedFalsePositives struct {
	at  time.Time
	set map[string]bool // rule \x00 path
}

const falsePositiveCacheTTL = 5 * time.Minute

func (c *falsePositiveCache) store(site string, hints []cr.FalsePositiveHint, now time.Time) {
	set := map[string]bool{}
	for _, h := range hints {
		set[h.RuleID+"\x00"+h.Path] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]cachedFalsePositives{}
	}
	c.entries[site] = cachedFalsePositives{at: now, set: set}
}

// possibleFalsePositives returns the hint set of a website for the alert
// feed; a stale or missing set is refreshed in the background (the alert
// feed never waits for a ring scan).
func (s *DashboardService) possibleFalsePositives(site string) map[string]bool {
	if s.requestRing == nil {
		return nil
	}
	now := s.now()
	c := &s.falsePositives
	c.mu.Lock()
	e, ok := c.entries[site]
	if (!ok || now.Sub(e.at) > falsePositiveCacheTTL) && !c.running[site] {
		if c.running == nil {
			c.running = map[string]bool{}
		}
		c.running[site] = true
		go func() {
			defer func() {
				c.mu.Lock()
				delete(c.running, site)
				c.mu.Unlock()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			to := s.now()
			st, err := s.requestRing.Alerts(ctx, site, to.Add(-24*time.Hour), to)
			if err != nil {
				return
			}
			c.store(site, s.hintsOf(ctx, st), to)
		}()
	}
	c.mu.Unlock()
	return e.set
}

// markFalsePositive sets AlertItem.possible_false_positive for a WAF alert
// whose rule and path template have a hint of the website.
func markFalsePositive(set map[string]bool, rules []string, path string) bool {
	if len(set) == 0 || path == "" {
		return false
	}
	t := pathtpl.Template(path)
	for _, r := range rules {
		if set[r+"\x00"+t] || set[r+"\x00"+path] {
			return true
		}
	}
	return false
}

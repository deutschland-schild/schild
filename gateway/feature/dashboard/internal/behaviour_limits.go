package internal

import (
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
)

// rateLimitDraft is a limit for the dry run.
type rateLimitDraft struct {
	Route   string        `json:"route"`
	Methods []string      `json:"methods,omitempty"`
	Limit   int           `json:"limit"`
	Window  config.Period `json:"window_s"`
	Burst   int           `json:"burst,omitempty"`
	Website string        `json:"website,omitempty"`
}

// rateLimitInput creates or replaces an own limit.
type rateLimitInput struct {
	Route              string        `json:"route"`
	Methods            []string      `json:"methods,omitempty"`
	Limit              int           `json:"limit"`
	Window             config.Period `json:"window_s"`
	Burst              int           `json:"burst,omitempty"`
	Mode               string        `json:"mode,omitempty"`
	Website            string        `json:"website,omitempty"`
	Label              string        `json:"label,omitempty"`
	ConfirmWebsiteWide bool          `json:"confirm_website_wide,omitempty"`
}

// rateLimitDryRun is the Probelauf result.
type rateLimitDryRun struct {
	WindowH    int  `json:"window_h"`
	Requests   int  `json:"requests"`
	WouldLimit int  `json:"would_limit"`
	Clients    int  `json:"clients"`
	Sampled    bool `json:"sampled"`
}

// rateLimit in the API.
type rateLimit struct {
	ID                 string        `json:"id"`
	Label              string        `json:"label,omitempty"`
	Route              string        `json:"route"`
	Methods            []string      `json:"methods,omitempty"`
	Limit              int           `json:"limit"`
	Window             config.Period `json:"window_s"`
	Burst              int           `json:"burst"`
	Mode               string        `json:"mode"`
	Website            string        `json:"website,omitempty"`
	Preset             string        `json:"preset,omitempty"`
	Recommended        string        `json:"recommended,omitempty"`
	ConfirmWebsiteWide bool          `json:"confirm_website_wide,omitempty"`
	Source             string        `json:"source"`
	Matched24h         int           `json:"matched_24h"`
	Exceeded24h        int           `json:"exceeded_24h"`
	Clients24h         int           `json:"clients_24h"`
}

// rateLimitPage is a page of limits.
type rateLimitPage struct {
	Items      []rateLimit `json:"items"`
	NextCursor *string     `json:"next_cursor"`
}

func limitView(l behaviour.LimitInForce) rateLimit {
	return rateLimit{ID: l.ID, Label: l.Label, Route: l.Route, Methods: l.Methods, Limit: l.Limit, Window: l.Window, Burst: l.Burst, Mode: l.Mode, Website: l.Website,
		Preset: l.Preset, Recommended: l.Recommended, ConfirmWebsiteWide: l.ConfirmWebsiteWide, Source: l.Source, Matched24h: l.Matched, Exceeded24h: l.Exceeded, Clients24h: l.Clients}
}

func (s *DashboardService) listRateLimits(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	q := &query{r: r}
	limit := q.limit()
	off := 0
	if c := r.URL.Query().Get("cursor"); c != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(c, "o"))
		if err != nil || n < 0 || !strings.HasPrefix(c, "o") {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		}
		off = n
	}
	if q.failed(w) {
		return
	}
	all := s.limitsInForce()
	page := rateLimitPage{Items: []rateLimit{}}
	for i := off; i < len(all) && len(page.Items) < limit; i++ {
		page.Items = append(page.Items, limitView(all[i]))
	}
	if off+limit < len(all) {
		c := "o" + strconv.Itoa(off+limit)
		page.NextCursor = &c
	}
	writeJSON(w, 200, page)
}

var (
	routeInputPattern   = regexp.MustCompile(`^/[A-Za-z0-9._~!&'()+,;=:@%/*-]{0,255}$`)
	websiteInputPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$`)
	limitMethods        = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}
)

// check validates the fields a draft and an input share.
func (d rateLimitDraft) check() []dashboard.FieldError {
	var fe []dashboard.FieldError
	if !routeInputPattern.MatchString(d.Route) {
		fe = append(fe, dashboard.FieldError{Pointer: "/route", Detail: "Pfad mit / am Anfang; * für einen Abschnitt, ** für beliebig viele"})
	}
	if d.Limit < 1 || d.Limit > 100000 {
		fe = append(fe, dashboard.FieldError{Pointer: "/limit", Detail: "1 bis 100000"})
	}
	if err := d.Window.Check(); err != nil {
		fe = append(fe, dashboard.FieldError{Pointer: "/window_s", Detail: "1 bis 86400 Sekunden"})
	}
	if d.Burst < 0 || d.Burst > 100000 {
		fe = append(fe, dashboard.FieldError{Pointer: "/burst", Detail: "1 bis 100000"})
	}
	for i, m := range d.Methods {
		if !limitMethods[m] {
			fe = append(fe, dashboard.FieldError{Pointer: "/methods/" + strconv.Itoa(i), Detail: "GET, HEAD, POST, PUT, PATCH, DELETE oder OPTIONS"})
		}
	}
	if d.Website != "" && (!websiteInputPattern.MatchString(d.Website) || len(d.Website) > 253) {
		fe = append(fe, dashboard.FieldError{Pointer: "/website", Detail: "Hostname, z. B. verein.example"})
	}
	return fe
}

func (s *DashboardService) limitFromInput(w http.ResponseWriter, in rateLimitInput, id string) (config.RateLimit, bool) {
	fe := rateLimitDraft{Route: in.Route, Methods: in.Methods, Limit: in.Limit, Window: in.Window, Burst: in.Burst, Website: in.Website}.check()
	if in.Mode != "" && in.Mode != config.BehaviourOff && in.Mode != config.BehaviourDetect && in.Mode != config.BehaviourBlock {
		fe = append(fe, dashboard.FieldError{Pointer: "/mode", Detail: "off, detect oder block"})
	}
	if len(in.Label) > 64 {
		fe = append(fe, dashboard.FieldError{Pointer: "/label", Detail: "höchstens 64 Zeichen"})
	}
	if config.WebsiteWideRoute(in.Route) && !in.ConfirmWebsiteWide {
		fe = append(fe, dashboard.FieldError{Pointer: "/confirm_website_wide", Detail: "Dieses Limit gilt für die ganze Website. Bestätige das ausdrücklich."})
	}
	if len(fe) > 0 {
		invalid(w, "Dieses Limit ist so nicht möglich.", fe...)
		return config.RateLimit{}, false
	}
	l := config.RateLimit{ID: id, Label: in.Label, Route: in.Route, Methods: in.Methods, Limit: in.Limit, Window: in.Window, Burst: in.Burst, Mode: in.Mode,
		Website: in.Website, ConfirmWebsiteWide: in.ConfirmWebsiteWide}
	if l.Burst == 0 {
		l.Burst = l.Limit
	}
	if l.Mode == "" {
		l.Mode = config.BehaviourDetect
	}
	return l, true
}

func (s *DashboardService) saveLimits(w http.ResponseWriter, r *http.Request, limits []config.RateLimit) bool {
	if err := s.rules.SetDashboardLimits(r.Context(), limits); err != nil {
		invalid(w, "Dieses Limit ist so nicht möglich: "+err.Error())
		return false
	}
	return true
}

func (s *DashboardService) findLimit(id string) *behaviour.LimitInForce {
	for _, l := range s.limitsInForce() {
		if l.ID == id {
			return &l
		}
	}
	return nil
}

func (s *DashboardService) createRateLimit(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	var in rateLimitInput
	if !decode(w, r, &in) {
		return
	}
	l, ok := s.limitFromInput(w, in, "rl-"+randomHex(4))
	if !ok {
		return
	}
	if !s.saveLimits(w, r, append(s.rules.DashboardLimits(), l)) {
		return
	}
	if cl := s.findLimit(l.ID); cl != nil {
		writeJSON(w, http.StatusCreated, limitView(*cl))
		return
	}
	s.internal(w, errors.New("rate limit not applied"))
}

// ownLimit finds a dashboard limit; answers 404 or 409 otherwise.
func (s *DashboardService) ownLimit(w http.ResponseWriter, id string) (int, bool) {
	for i, l := range s.rules.DashboardLimits() {
		if l.ID == id {
			return i, true
		}
	}
	if s.findLimit(id) != nil {
		problem(w, http.StatusConflict, "config_limit", "Dieses Limit ist voreingestellt oder steht in der Konfiguration (rate_limits beim Modul behaviour) und lässt sich nur dort ändern.", nil)
		return 0, false
	}
	problem(w, http.StatusNotFound, "not_found", "Dieses Limit gibt es nicht.", nil)
	return 0, false
}

func (s *DashboardService) updateRateLimit(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	var in rateLimitInput
	if !decode(w, r, &in) {
		return
	}
	id := r.PathValue("limit_id")
	i, ok := s.ownLimit(w, id)
	if !ok {
		return
	}
	l, ok := s.limitFromInput(w, in, id)
	if !ok {
		return
	}
	ls := s.rules.DashboardLimits()
	ls[i] = l
	if !s.saveLimits(w, r, ls) {
		return
	}
	writeJSON(w, 200, limitView(*s.findLimit(id)))
}

func (s *DashboardService) deleteRateLimit(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	i, ok := s.ownLimit(w, r.PathValue("limit_id"))
	if !ok {
		return
	}
	ls := s.rules.DashboardLimits()
	ls = append(ls[:i], ls[i+1:]...)
	if !s.saveLimits(w, r, ls) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// dryRunScan bounds the rows a Probelauf reads.
const dryRunScan = 200000

func (s *DashboardService) dryRunRateLimit(w http.ResponseWriter, r *http.Request) {
	var d rateLimitDraft
	if !decode(w, r, &d) {
		return
	}
	if fe := d.check(); len(fe) > 0 {
		invalid(w, "Dieses Limit ist so nicht möglich.", fe...)
		return
	}
	rules := s.rules
	if rules == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "Diese Einstellung lässt sich hier nicht ändern.", nil)
		return
	}
	try, err := rules.TryLimit(config.RateLimit{Route: d.Route, Methods: d.Methods, Limit: d.Limit, Window: d.Window, Burst: d.Burst, Website: d.Website})
	if err != nil {
		invalid(w, "Dieses Limit ist so nicht möglich: "+err.Error())
		return
	}
	prefix := d.Route
	if i := strings.IndexByte(prefix, '*'); i >= 0 {
		prefix = prefix[:i]
	}
	rows, err := stored_events.RequestsSince(r.Context(), s.store, s.now().Add(-24*time.Hour), prefix, dryRunScan)
	if err != nil {
		s.internal(w, err)
		return
	}
	matching, over, clients := try(func(yield func(time.Time, netip.Addr, string, string, string) bool) {
		for _, x := range rows {
			ip, err := netip.ParseAddr(x.IP)
			if err != nil {
				continue
			}
			if !yield(x.Time, ip, x.Method, x.Host, x.Path) {
				return
			}
		}
	})
	// Unremarkable requests are stored as a sample (gate: EventsPerSecond,
	// SampleRate), so the result is a lower bound.
	writeJSON(w, 200, rateLimitDryRun{WindowH: 24, Requests: matching, WouldLimit: over, Clients: clients, Sampled: true})
}

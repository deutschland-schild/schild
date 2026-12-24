package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// v0.4 (FEAT-06): distributed attacks ("Wellen"). Address-free views; the
// recent requests in a wave detail are ordinary local events.

// wave in the API.
type wave struct {
	ID                  string  `json:"id"`
	Time                string  `json:"time"`
	Detector            string  `json:"detector"`
	Host                string  `json:"host,omitempty"`
	Route               string  `json:"route"`
	Senders             int     `json:"senders"`
	Count               int     `json:"count"`
	Threshold           int     `json:"threshold"`
	WindowS             int     `json:"window_s"`
	Baseline            float64 `json:"baseline,omitempty"`
	Fingerprint         string  `json:"fingerprint,omitempty"`
	FingerprintKind     string  `json:"fingerprint_kind,omitempty"`
	UserAgents          int     `json:"user_agents,omitempty"`
	RequestSig          string  `json:"request_sig,omitempty"`
	WAFRules            []int   `json:"waf_rules,omitempty"`
	Response            string  `json:"response"`
	Mode                string  `json:"mode"`
	Action              string  `json:"action"`
	Reason              string  `json:"reason,omitempty"`
	Until               *string `json:"until,omitempty"`
	Active              bool    `json:"active"`
	EndedAt             *string `json:"ended_at,omitempty"`
	EndReason           string  `json:"end_reason,omitempty"`
	Stopped             int     `json:"stopped"`
	SuggestSecondFactor bool    `json:"suggest_second_factor,omitempty"`
}

// wavePage is a page of waves.
type wavePage struct {
	Items      []wave  `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// waveDetail is one wave with recent requests on its route.
type waveDetail struct {
	Wave     wave           `json:"wave"`
	Requests []eventSummary `json:"requests"`
}

// detectorThresholds in the API.
type detectorThresholds struct {
	Count   int     `json:"count"`
	WindowS int     `json:"window_s"`
	Factor  float64 `json:"factor,omitempty"`
}

// detectorSetting is one detector.
type detectorSetting struct {
	// Fixed are the names of the values the config sets.
	Fixed         []string           `json:"fixed"`
	ID            string             `json:"id"`
	Mode          string             `json:"mode"`
	EffectiveMode string             `json:"effective_mode"`
	Thresholds    detectorThresholds `json:"thresholds"`
	Defaults      detectorThresholds `json:"defaults"`
	Waves24h      int                `json:"waves_24h"`
}

// distributedSettings is GET /distributed/settings.
type distributedSettings struct {
	Detectors       []detectorSetting      `json:"detectors"`
	LearningDays    int                    `json:"learning_days"`
	LearningUntil   *string                `json:"learning_until"`
	GatewayObserve  bool                   `json:"gateway_observe"`
	RouteTighten    config.RouteTighten    `json:"route_tighten"`
	AccountSlowdown config.AccountSlowdown `json:"account_slowdown"`
	Routes          []string               `json:"routes,omitempty"`
	FingerprintKind string                 `json:"fingerprint_kind"`
}

// detectorModes is the detectors part of a settings patch.
type detectorModes struct {
	RouteWave          *string `json:"route_wave,omitempty"`
	AccountWave        *string `json:"account_wave,omitempty"`
	ShapeWave          *string `json:"shape_wave,omitempty"`
	FingerprintCluster *string `json:"fingerprint_cluster,omitempty"`
	Inconsistency      *string `json:"inconsistency,omitempty"`
}

// detectorThresholdsPatch sets the thresholds of one detector (FEAT-06). It
// replaces what the dashboard set before; a field left out falls back to
// the configuration or the built-in default, an empty object to all of them.
type detectorThresholdsPatch struct {
	Count   *int     `json:"count,omitempty"`
	WindowS *int     `json:"window_s,omitempty"`
	Factor  *float64 `json:"factor,omitempty"`
}

// distributedSettingsPatch is PATCH /distributed/settings.
type distributedSettingsPatch struct {
	Detectors *detectorModes `json:"detectors,omitempty"`
	// Thresholds by detector id (FEAT-06).
	Thresholds map[string]detectorThresholdsPatch `json:"thresholds,omitempty"`
}

// thresholdsFromPatches checks a thresholds patch against the bounds of
// schild.schema.json (distributedDetector), so a refused value names its
// field. The config validation of the commit stays the authority.
func thresholdsFromPatches(in map[string]detectorThresholdsPatch) (map[string]config.DetectorThresholds, []dashboard.FieldError) {
	out := map[string]config.DetectorThresholds{}
	var errs []dashboard.FieldError
	for id, p := range in {
		at := "/thresholds/" + id
		if (&config.DistributedDetectors{}).Get(id) == nil {
			errs = append(errs, dashboard.FieldError{Pointer: at, Detail: "unbekannte Erkennung"})
			continue
		}
		var t config.DetectorThresholds
		if v := p.Count; v != nil {
			if t.Count = *v; *v < 3 || *v > 100000 {
				errs = append(errs, dashboard.FieldError{Pointer: at + "/count", Detail: "3 bis 100000"})
			}
		}
		if v := p.WindowS; v != nil {
			if t.WindowS = *v; *v < 30 || *v > 3600 {
				errs = append(errs, dashboard.FieldError{Pointer: at + "/window_s", Detail: "30 bis 3600 Sekunden"})
			}
		}
		if v := p.Factor; v != nil {
			if t.Factor = *v; id != config.DetectorRouteWave || *v < 2 || *v > 1000 {
				errs = append(errs, dashboard.FieldError{Pointer: at + "/factor", Detail: "nur bei route_wave, 2 bis 1000"})
			}
		}
		out[id] = t
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Pointer < errs[j].Pointer })
	return out, errs
}

func (s *DashboardService) distributedRoutes(a func(string, http.HandlerFunc)) {
	a("GET "+apiPrefix+"/distributed/waves", s.listWaves)
	a("GET "+apiPrefix+"/distributed/waves/{wave_id}", s.getWave)
	a("POST "+apiPrefix+"/distributed/waves/{wave_id}/end", s.asOperation("endWave", s.endWave))
	a("GET "+apiPrefix+"/distributed/settings", s.getDistributedSettings)
	a("PATCH "+apiPrefix+"/distributed/settings", s.asOperation("updateDistributedSettings", s.updateDistributedSettings))
}

var loginPaths = map[string]bool{"/wp-login.php": true, "/administrator/index.php": true, "/index.php": true, "/user/login": true, "/index.php/login": true,
	"/typo3/login": true, "/typo3/index.php": true, "/login": true, "/signin": true, "/api/login": true, "/auth/login": true}

func waveFromMemory(w behaviour.Wave, now time.Time) wave {
	v := wave{ID: w.ID, Time: timeText(w.Started), Detector: w.Detector, Host: w.Host, Route: w.Route, Senders: w.Senders, Count: w.Count, Threshold: w.Threshold,
		WindowS: w.WindowS, Baseline: w.Baseline, Fingerprint: w.Fingerprint, FingerprintKind: w.FPKind, UserAgents: w.UserAgents, RequestSig: w.RequestSig,
		WAFRules: w.WAFRules, Response: w.Response, Mode: modeOf(w.Mode), Action: w.Action, Reason: w.Reason, Active: w.Active(now), EndReason: w.EndReason,
		Stopped: w.Stopped, SuggestSecondFactor: w.Detector != config.DetectorShapeWave && loginPaths[w.Route]}
	if w.Action == config.DistributedRespond {
		v.Until = timeTextOrNil(w.Until)
	}
	v.EndedAt = timeTextOrNil(w.Ended)
	return v
}

func modeOf(m string) string {
	if m == config.DistributedRespond {
		return m
	}
	return config.DistributedObserve
}

// waveOf builds a wave from its detected event, completed by the in-memory
// state (running, stopped, end) while the process has it.
func (s *DashboardService) waveOf(e *stored_events.EventRow, now time.Time) (wave, bool) {
	if e.Type != events.DistributedDetected {
		return wave{}, false
	}
	if rules := s.rules; rules != nil {
		if w, ok := rules.Wave(e.ID); ok {
			return waveFromMemory(w, now), true
		}
	}
	var ev struct {
		Data events.DistributedDetectedData `json:"data"`
	}
	if json.Unmarshal(e.Body, &ev) != nil {
		return wave{}, false
	}
	d := ev.Data
	v := wave{ID: e.ID, Time: timeText(e.Time), Detector: d.Detector, Host: d.Host, Route: d.Route, Senders: d.Senders, Count: d.Count, Threshold: d.Threshold,
		WindowS: d.WindowS, Baseline: d.Baseline, Fingerprint: d.Fingerprint, FingerprintKind: d.FingerprintKind, UserAgents: d.UserAgents,
		RequestSig: d.RequestSig, WAFRules: d.WAFRules, Response: d.Response, Mode: d.Mode, Action: d.Action, Reason: d.Reason,
		SuggestSecondFactor: d.Detector != config.DetectorShapeWave && loginPaths[d.Route]}
	if d.Until != "" {
		u := d.Until
		v.Until = &u
	}
	return v, true
}

func (s *DashboardService) listWaves(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	f := stored_events.EventFilter{Type: events.DistributedDetected}
	f.From, f.To = q.time("from"), q.time("to")
	f.Site = s.siteParam(q)
	det := q.enum("detector", config.DetectorIDs...)
	active := q.enum("active", "true", "false")
	limit, cursor := q.limit(), q.cursor()
	if q.failed(w) {
		return
	}
	if det != "" {
		f.SummaryPrefix = "distributed " + det + " "
	}
	rows, next, err := stored_events.ListEvents(r.Context(), s.store, f, cursor, limit)
	if err != nil {
		s.internal(w, err)
		return
	}
	now := s.now()
	page := wavePage{Items: []wave{}, NextCursor: nextCursor(next)}
	for _, e := range rows {
		v, ok := s.waveOf(e, now)
		if !ok || (active == "true" && !v.Active) || (active == "false" && v.Active) {
			continue
		}
		page.Items = append(page.Items, v)
	}
	writeJSON(w, 200, page)
}

func (s *DashboardService) loadWave(w http.ResponseWriter, r *http.Request) (*stored_events.EventRow, bool) {
	id := r.PathValue("wave_id")
	notFound := func() { problem(w, 404, "not_found", "Diese Welle gibt es nicht (mehr).", nil) }
	if !uuidPattern.MatchString(id) {
		notFound()
		return nil, false
	}
	e, err := stored_events.GetEvent(r.Context(), s.store, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && e.Type != events.DistributedDetected) {
		notFound()
		return nil, false
	}
	if err != nil {
		s.internal(w, err)
		return nil, false
	}
	return e, true
}

func (s *DashboardService) getWave(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadWave(w, r)
	if !ok {
		return
	}
	now := s.now()
	v, _ := s.waveOf(e, now)
	d := waveDetail{Wave: v, Requests: []eventSummary{}}
	if v.Route != "" && v.Route[0] == '/' {
		win := time.Duration(max(v.WindowS, 60)) * time.Second
		rows, _, err := stored_events.ListEvents(r.Context(), s.store, stored_events.EventFilter{Path: v.Route, From: e.Time.Add(-win), To: e.Time.Add(5 * time.Minute),
			Types: []string{events.RequestEvaluated, events.RequestBlocked}}, 0, 100)
		if err == nil {
			for _, x := range rows {
				d.Requests = append(d.Requests, eventSummaryOf(x))
			}
		}
	}
	writeJSON(w, 200, d)
}

func (s *DashboardService) endWave(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	e, ok := s.loadWave(w, r)
	if !ok {
		return
	}
	wv, known, active := s.rules.EndWave(e.ID)
	if !known || !active {
		problem(w, http.StatusConflict, "not_active", "Diese Reaktion läuft nicht mehr.", nil)
		return
	}
	// The response ran in the engine, not in schild.db: the entry is written
	// before the answer.
	en := s.newAuditEntry(r, "wave.end", "endWave")
	en.Subject, en.Website = e.ID, auditWebsite(e.Site)
	en.Before, en.After = map[string]any{"state": "active"}, map[string]any{"state": "ended"}
	if !s.auditEntryWritten(w, s.audit.Write(r.Context(), en)) {
		return
	}
	if s.log != nil {
		s.log.Info("distributed response ended in the dashboard", "wave", e.ID, "detector", wv.Detector)
	}
	writeJSON(w, 200, waveFromMemory(wv, s.now()))
}

func (s *DashboardService) distributedSettings(ctx context.Context) distributedSettings {
	c, in := s.rules.Settings(), s.rules.Rules()
	out := distributedSettings{LearningDays: c.LearningDays, LearningUntil: timeTextOrNil(in.LearningUntil), GatewayObserve: s.config().Mode == "observe",
		RouteTighten: c.RouteTighten, AccountSlowdown: c.AccountSlowdown, Routes: c.Routes, FingerprintKind: behaviourFPHeaders}
	if c.JA4Header != "" {
		out.FingerprintKind = behaviourFPJA4
	}
	for _, x := range in.Detectors {
		t, d := x.Thresholds, x.Defaults
		out.Detectors = append(out.Detectors, detectorSetting{ID: x.ID, Fixed: append([]string{}, c.Fixed[x.ID]...), Mode: x.Mode, EffectiveMode: x.EffectiveMode, Waves24h: x.Waves,
			Thresholds: detectorThresholds{Count: t.Count, WindowS: t.WindowS, Factor: t.Factor},
			Defaults:   detectorThresholds{Count: d.Count, WindowS: d.WindowS, Factor: d.Factor}})
	}
	return out
}

func (s *DashboardService) getDistributedSettings(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	writeJSON(w, 200, s.distributedSettings(r.Context()))
}

func (s *DashboardService) updateDistributedSettings(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	var p distributedSettingsPatch
	if !decode(w, r, &p) {
		return
	}
	modes := map[string]string{}
	if d := p.Detectors; d != nil {
		for id, v := range map[string]*string{config.DetectorRouteWave: d.RouteWave, config.DetectorAccountWave: d.AccountWave, config.DetectorShapeWave: d.ShapeWave,
			config.DetectorFingerprintCluster: d.FingerprintCluster, config.DetectorInconsistency: d.Inconsistency} {
			if v == nil {
				continue
			}
			if *v != config.DistributedOff && *v != config.DistributedObserve && *v != config.DistributedRespond {
				invalid(w, "Unbekannter Modus.", dashboard.FieldError{Pointer: "/detectors/" + id, Detail: "off, observe oder respond"})
				return
			}
			modes[id] = *v
		}
	}
	thresholds, errs := thresholdsFromPatches(p.Thresholds)
	if len(errs) > 0 {
		invalid(w, "Diese Schwelle ist nicht möglich.", errs...)
		return
	}
	err := s.rules.ChangeDetectors(r.Context(), modes, thresholds)
	if errors.Is(err, behaviour.ErrSetInConfig) {
		problem(w, http.StatusConflict, "config_limit", "Dieser Wert steht im Caddyfile (Modul behaviour) und lässt sich nur dort ändern.", nil)
		return
	}
	if err != nil {
		invalid(w, "Diese Einstellung ist nicht möglich: "+err.Error())
		return
	}
	writeJSON(w, 200, s.distributedSettings(r.Context()))
}

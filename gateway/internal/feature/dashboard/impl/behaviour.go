package impl

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// v0.4 (FEAT-05): behaviour across requests and rate limits. Everything here
// is local: hits are local events, blocks and counters live in memory.

// behaviourHit is one scenario hit or rate-limit record.
type behaviourHit struct {
	ID          string             `json:"id"`
	Time        string             `json:"time"`
	Kind        string             `json:"kind"`
	Scenario    string             `json:"scenario,omitempty"`
	Scope       string             `json:"scope,omitempty"`
	LimitID     string             `json:"limit_id,omitempty"`
	LimitLabel  string             `json:"limit_label,omitempty"`
	IP          string             `json:"ip,omitempty"`
	KeyBits     int                `json:"key_bits,omitempty"`
	Geo         *eventGeo          `json:"geo,omitempty"`
	Host        string             `json:"host,omitempty"`
	Route       string             `json:"route,omitempty"`
	Preset      string             `json:"preset,omitempty"`
	Count       int                `json:"count"`
	Threshold   int                `json:"threshold"`
	WindowS     int                `json:"window_s"`
	PerS        int                `json:"per_s,omitempty"`
	Mode        string             `json:"mode"`
	Action      string             `json:"action"`
	WouldAction string             `json:"would_action,omitempty"`
	Reason      string             `json:"reason,omitempty"`
	Level       int                `json:"level,omitempty"`
	DurationS   int                `json:"duration_s,omitempty"`
	Until       *string            `json:"until,omitempty"`
	Incident    decisions.Incident `json:"incident,omitzero"`
	Active      bool               `json:"active"`
	Released    bool               `json:"released"`
}

// behaviourHitPage is a page of hits.
type behaviourHitPage struct {
	Items      []behaviourHit `json:"items"`
	NextCursor *string        `json:"next_cursor"`
}

// behaviourBlock is a running block of a client key.
// FEAT-05 amendment: the duration comes from the ladder of NetClass; Persisted
// blocks (over 24 h) survive a restart.
type behaviourBlock struct {
	Source    decisions.Source   `json:"source"`
	Until     string             `json:"until"`
	Level     int                `json:"level"`
	Incident  decisions.Incident `json:"incident,omitzero"`
	NetClass  netclass.Class     `json:"net_class,omitzero"`
	DurationS int                `json:"duration_s,omitempty"`
	Persisted bool               `json:"persisted,omitempty"`
	// EndedAt (contracts v0.5): set once the block is no longer in force
	// (ran out, lifted, or ended by a restart); absent while it runs.
	EndedAt string `json:"ended_at,omitempty"`
	// SetBy and AgentReason (FEAT-13): only on a block an agent set. The reason is
	// the agent's text: render it as text.
	SetBy       *blockSetBy `json:"set_by,omitempty"`
	AgentReason string      `json:"agent_reason,omitempty"`
}

// blockSetBy names the agent token that set a block. It comes from the event
// of the block, so the name stays after the token is revoked.
type blockSetBy struct {
	TokenID    string `json:"token_id"`
	TokenLabel string `json:"token_label"`
}

func blockView(b behaviour.Block) behaviourBlock {
	out := behaviourBlock{Source: b.Source, Until: timeText(b.Until), Level: b.Level, Incident: b.Incident, NetClass: b.NetClass, Persisted: b.Persisted}
	if d := int(b.Duration / time.Second); d >= 1 {
		out.DurationS = min(d, events.MaxBlockHostingS)
	}
	return out
}

// behaviourHitDetail is one hit with context.
type behaviourHitDetail struct {
	Hit         behaviourHit     `json:"hit"`
	Requests    []eventSummary   `json:"requests"`
	Blocks      []behaviourBlock `json:"blocks"`
	Allowlisted bool             `json:"allowlisted"`
}

// scenarioThresholds in the API.
type scenarioThresholds struct {
	Count          int     `json:"count"`
	WindowS        int     `json:"window_s"`
	SlowCount      int     `json:"slow_count,omitempty"`
	SlowWindowS    int     `json:"slow_window_s,omitempty"`
	BaselineFactor float64 `json:"baseline_factor,omitempty"`
}

// scenarioSetting is one scenario in the settings.
type scenarioSetting struct {
	// Fixed are the names of the values the config sets.
	Fixed         []string           `json:"fixed"`
	ID            string             `json:"id"`
	Mode          string             `json:"mode"`
	EffectiveMode string             `json:"effective_mode"`
	Recommended   string             `json:"recommended"`
	Thresholds    scenarioThresholds `json:"thresholds"`
	Defaults      scenarioThresholds `json:"defaults"`
	Hits24h       int                `json:"hits_24h"`
	WouldBlock24h int                `json:"would_block_24h"`
	BlocksActive  int                `json:"blocks_active"`
}

// behaviourSettings is GET /behaviour/settings.
type behaviourSettings struct {
	Scenarios          []scenarioSetting `json:"scenarios"`
	Presets            []string          `json:"presets"`
	BlockStepsS        []int             `json:"block_steps_s"`
	BlockCapS          int               `json:"block_cap_s"`
	HostingBlockStepsS []int             `json:"hosting_block_steps_s,omitempty"`
	HostingBlockCapS   int               `json:"hosting_block_cap_s,omitempty"`
	InstalledAt        *string           `json:"installed_at,omitempty"`
	// LearningUntil is the end of the learning period; before it no scenario
	// blocks. Nil when the first start is unknown (keeps learning).
	LearningUntil *string `json:"learning_until"`
}

// scenarioModes is the scenarios part of a settings patch.
type scenarioModes struct {
	LoginBruteforce    *string `json:"login_bruteforce,omitempty"`
	CredentialStuffing *string `json:"credential_stuffing,omitempty"`
	PathProbing        *string `json:"path_probing,omitempty"`
	AggressiveCrawl    *string `json:"aggressive_crawl,omitempty"`
	WAFRepeat          *string `json:"waf_repeat,omitempty"`
}

func (m *scenarioModes) asMap() map[string]string {
	out := map[string]string{}
	for id, v := range map[string]*string{config.ScenarioLoginBruteforce: m.LoginBruteforce, config.ScenarioCredentialStuffing: m.CredentialStuffing,
		config.ScenarioPathProbing: m.PathProbing, config.ScenarioAggressiveCrawl: m.AggressiveCrawl, config.ScenarioWAFRepeat: m.WAFRepeat} {
		if v != nil {
			out[id] = *v
		}
	}
	return out
}

// scenarioThresholdsPatch sets the thresholds of one scenario (FEAT-05). It
// replaces what the dashboard set before; a field left out falls back to
// the configuration or the built-in default, an empty object to all of them.
type scenarioThresholdsPatch struct {
	Count          *int     `json:"count,omitempty"`
	WindowS        *int     `json:"window_s,omitempty"`
	SlowCount      *int     `json:"slow_count,omitempty"`
	SlowWindowS    *int     `json:"slow_window_s,omitempty"`
	BaselineFactor *float64 `json:"baseline_factor,omitempty"`
}

// scenarioThresholdPatches is the thresholds part of a settings patch.
type scenarioThresholdPatches struct {
	LoginBruteforce    *scenarioThresholdsPatch `json:"login_bruteforce,omitempty"`
	CredentialStuffing *scenarioThresholdsPatch `json:"credential_stuffing,omitempty"`
	PathProbing        *scenarioThresholdsPatch `json:"path_probing,omitempty"`
	AggressiveCrawl    *scenarioThresholdsPatch `json:"aggressive_crawl,omitempty"`
	WAFRepeat          *scenarioThresholdsPatch `json:"waf_repeat,omitempty"`
}

// thresholdBounds mirrors the module behaviour, so
// a refused value names its field. The config validation of the commit stays
// the authority.
type thresholdBounds struct{ minCount, minWindowS, maxWindowS int }

var scenarioBounds = map[string]thresholdBounds{
	config.ScenarioLoginBruteforce:    {2, 1, 86400},
	config.ScenarioCredentialStuffing: {2, 1, 86400},
	config.ScenarioPathProbing:        {2, 1, 86400},
	config.ScenarioAggressiveCrawl:    {10, 10, 3600},
	config.ScenarioWAFRepeat:          {2, 1, 86400},
}

// asMap returns the patched thresholds by scenario (zero fields: not set)
// and what the bounds refuse.
func (m *scenarioThresholdPatches) asMap() (map[string]config.Thresholds, []dashboard.FieldError) {
	out := map[string]config.Thresholds{}
	var errs []dashboard.FieldError
	for id, p := range map[string]*scenarioThresholdsPatch{config.ScenarioLoginBruteforce: m.LoginBruteforce, config.ScenarioCredentialStuffing: m.CredentialStuffing,
		config.ScenarioPathProbing: m.PathProbing, config.ScenarioAggressiveCrawl: m.AggressiveCrawl, config.ScenarioWAFRepeat: m.WAFRepeat} {
		if p == nil {
			continue
		}
		t, fe := thresholdBoundsOf(id, p)
		out[id] = t
		errs = append(errs, fe...)
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Pointer < errs[j].Pointer })
	return out, errs
}

// thresholdBoundsOf validates the patch of one scenario and returns what it
// would set (zero fields: not set) and every value the bounds refuse.
func thresholdBoundsOf(id string, p *scenarioThresholdsPatch) (config.Thresholds, []dashboard.FieldError) {
	b, at := scenarioBounds[id], "/thresholds/"+id
	var errs []dashboard.FieldError
	bad := func(field, detail string) {
		errs = append(errs, dashboard.FieldError{Pointer: at + "/" + field, Detail: detail})
	}
	var t config.Thresholds
	if v := p.Count; v != nil {
		if t.Count = *v; *v < b.minCount || *v > 100000 {
			bad("count", fmt.Sprintf("%d bis 100000", b.minCount))
		}
	}
	if v := p.WindowS; v != nil {
		if t.WindowS = *v; *v < b.minWindowS || *v > b.maxWindowS {
			bad("window_s", fmt.Sprintf("%d bis %d Sekunden", b.minWindowS, b.maxWindowS))
		}
	}
	slow := id == config.ScenarioLoginBruteforce
	if v := p.SlowCount; v != nil {
		if t.SlowCount = *v; !slow || *v < 2 || *v > 100000 {
			bad("slow_count", "nur bei login_bruteforce, 2 bis 100000")
		}
	}
	if v := p.SlowWindowS; v != nil {
		if t.SlowWindowS = *v; !slow || *v < 60 || *v > 86400 {
			bad("slow_window_s", "nur bei login_bruteforce, 60 bis 86400 Sekunden")
		}
	}
	if v := p.BaselineFactor; v != nil {
		if t.BaselineFactor = *v; id != config.ScenarioAggressiveCrawl || *v < 2 || *v > 1000 {
			bad("baseline_factor", "nur bei aggressive_crawl, 2 bis 1000")
		}
	}
	return t, errs
}

// behaviourSettingsPatch is PATCH /behaviour/settings.
type behaviourSettingsPatch struct {
	Scenarios  *scenarioModes            `json:"scenarios,omitempty"`
	Thresholds *scenarioThresholdPatches `json:"thresholds,omitempty"`
	// PresetLimitModes switches preset limits by id (FEAT-05).
	PresetLimitModes map[string]string `json:"preset_limit_modes,omitempty"`
}

func (s *DashboardService) behaviourRoutes(a func(string, http.HandlerFunc)) {
	a("GET "+apiPrefix+"/behaviour/hits", s.listBehaviourHits)
	a("GET "+apiPrefix+"/behaviour/hits/{id}", s.getBehaviourHit)
	a("GET "+apiPrefix+"/behaviour/settings", s.getBehaviourSettings)
	a("PATCH "+apiPrefix+"/behaviour/settings", s.asOperation("updateBehaviourSettings", s.updateBehaviourSettings))
	a("GET "+apiPrefix+"/behaviour/rate-limits", s.listRateLimits)
	a("POST "+apiPrefix+"/behaviour/rate-limits", s.asOperation("createRateLimit", s.createRateLimit))
	a("POST "+apiPrefix+"/behaviour/rate-limits/dry-run", s.asOperation("dryRunRateLimit", s.dryRunRateLimit))
	a("PATCH "+apiPrefix+"/behaviour/rate-limits/{limit_id}", s.asOperation("updateRateLimit", s.updateRateLimit))
	a("DELETE "+apiPrefix+"/behaviour/rate-limits/{limit_id}", s.asOperation("deleteRateLimit", s.deleteRateLimit))
	a("POST "+apiPrefix+"/behaviour/release", s.asOperation("releaseClient", s.releaseClient))
	a("GET "+apiPrefix+"/blocks", s.listBlocks)
	a("POST "+apiPrefix+"/blocks", s.asOperation("createBlock", s.createBlock))
}

func (s *DashboardService) behaviourAvailable(w http.ResponseWriter) bool {
	if s.blocks == nil || s.rules == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "Verhalten und Limits sind auf diesem Gateway nicht aktiv.", nil)
		return false
	}
	return true
}

var scenarioIDs = config.ScenarioIDs

// dropChallenge shows a hit of an event written before FEAT-05 without the old
// mode challenge: it only ever observed, there was no browser check.
func (h *behaviourHit) dropChallenge() {
	const challenge, unavailable = "challenge", "challenge_unavailable"
	if h.Mode == challenge {
		h.Mode = behaviourActionObserve
	}
	if h.Action == challenge {
		h.Action = behaviourActionObserve
	}
	if h.WouldAction == challenge {
		h.WouldAction = behaviourActionObserve
	}
	if h.Reason == unavailable {
		h.Reason = ""
	}
}

// fillScenario fills the fields of a scenario hit.
func (h *behaviourHit) fillScenario(d *events.BehaviourTriggeredData) {
	h.Kind, h.Scenario, h.Scope = "scenario", d.Scenario, d.Scope
	h.KeyBits, h.Host, h.Route, h.Preset = d.KeyBits, d.Host, d.Route, d.Preset
	h.Count, h.Threshold, h.WindowS = d.Count, d.Threshold, d.WindowS
	h.Mode, h.Action, h.WouldAction, h.Reason, h.Level, h.Incident = d.Mode, d.Action, d.WouldAction, d.Reason, d.Level, d.Incident
	h.dropChallenge()
	h.DurationS = d.DurationS
	if d.Until != "" {
		u := d.Until
		h.Until = &u
	}
}

// fillRateLimit fills the fields of a rate-limit hit.
func (h *behaviourHit) fillRateLimit(d *events.RateLimitExceededData, limits []behaviour.LimitInForce) {
	h.Kind, h.LimitID, h.Scope = "rate_limit", d.LimitID, ""
	h.KeyBits, h.Host, h.Route = d.KeyBits, d.Host, d.Route
	h.Count, h.Threshold, h.WindowS, h.PerS = d.Count, d.Limit, d.PerS, d.PerS
	h.Mode, h.Action, h.Reason = d.Mode, d.Action, d.Reason
	if d.Action == behaviourActionObserve && d.Reason == "" {
		h.WouldAction = behaviourActionBlock
	}
	for _, l := range limits {
		if l.ID == d.LimitID {
			h.LimitLabel, h.Preset = l.Label, l.Preset
		}
	}
}

// hitClient fills the client fields of a hit: address, geo, whether the block
// is still in force and whether the client was released since.
func (s *DashboardService) hitClient(h *behaviourHit, client *events.Client, eventID string, when, now time.Time) {
	h.IP = client.IP
	g := client.Geo
	h.Geo = &eventGeo{Country: g.Country, City: g.City, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
	ip, err := netip.ParseAddr(client.IP)
	blocks, rules := s.blocks, s.rules
	if err != nil || blocks == nil || rules == nil {
		return
	}
	if h.Kind == "scenario" && h.Action == behaviourActionBlock {
		// A block restored at start (FEAT-05 amendment, kept in
		// schild.db) does not know its event id; its incident
		// number names the hit (FEAT-04 measurement C: restored
		// blocks showed active false while still blocking).
		if b, ok := blocks.RunningFor(ip); ok && (b.EventID == eventID || b.EventID == "" && !b.Incident.IsZero() && b.Incident == h.Incident) {
			h.Active = true
		}
	}
	h.Released = rules.ReleasedSince(ip, when)
	if !h.Released && h.Scenario != "" && s.releasedClients.Has(ip, decisions.Behaviour(h.Scenario), now) {
		h.Released = true
		h.Active = false
	}
}

// hitOf reads a hit from its event; limits name the rate limit of one.
func (s *DashboardService) hitOf(e *stored_events.EventRow, now time.Time, limits []behaviour.LimitInForce) (behaviourHit, bool) {
	var ev struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(e.Body, &ev) != nil {
		return behaviourHit{}, false
	}
	h := behaviourHit{ID: e.ID, Time: timeText(e.Time)}
	var client *events.Client
	switch e.Type {
	case events.BehaviourTriggered:
		var d events.BehaviourTriggeredData
		if json.Unmarshal(ev.Data, &d) != nil {
			return h, false
		}
		h.fillScenario(&d)
		client = d.Client
	case events.RateLimitExceeded:
		var d events.RateLimitExceededData
		if json.Unmarshal(ev.Data, &d) != nil {
			return h, false
		}
		h.fillRateLimit(&d, limits)
		c := d.Client
		client = &c
	default:
		return h, false
	}
	if client != nil {
		s.hitClient(&h, client, e.ID, e.Time, now)
	}
	return h, true
}

func (s *DashboardService) listBehaviourHits(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	f := stored_events.EventFilter{IP: q.str("ip", 64, nil)}
	f.Site = s.siteParam(q)
	f.From, f.To = q.time("from"), q.time("to")
	kind := q.enum("kind", "scenario", "rate_limit")
	scenario := q.enum("scenario", scenarioIDs...)
	active := q.enum("active", "true", "false")
	limit, cursor := q.limit(), q.cursor()
	if q.failed(w) {
		return
	}
	switch {
	case scenario != "":
		f.Type, f.SummaryPrefix = events.BehaviourTriggered, "behaviour "+scenario+" "
	case kind == "scenario":
		f.Type = events.BehaviourTriggered
	case kind == "rate_limit":
		f.Type = events.RateLimitExceeded
	default:
		f.Types = []string{events.BehaviourTriggered, events.RateLimitExceeded}
	}
	if active == "true" {
		f.Type, f.Types, f.Outcome = events.BehaviourTriggered, nil, behaviourActionBlock
		if f.From.IsZero() {
			f.From = s.now().Add(-behaviourMaxBlock)
		}
	}
	rows, next, err := stored_events.ListEvents(r.Context(), s.store, f, cursor, limit)
	if err != nil {
		s.internal(w, err)
		return
	}
	now := s.now()
	page := behaviourHitPage{Items: []behaviourHit{}, NextCursor: nextCursor(next)}
	limits := s.limitsInForce()
	for _, e := range rows {
		h, ok := s.hitOf(e, now, limits)
		if !ok || (active == "true" && !h.Active) || (active == "false" && h.Active) {
			continue
		}
		page.Items = append(page.Items, h)
	}
	writeJSON(w, 200, page)
}

func (s *DashboardService) getBehaviourHit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	notFound := func() { problem(w, 404, "not_found", "Diesen Treffer gibt es nicht (mehr).", nil) }
	if !uuidPattern.MatchString(id) {
		notFound()
		return
	}
	e, err := stored_events.GetEvent(r.Context(), s.store, id)
	if errors.Is(err, store.ErrNotFound) {
		notFound()
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	now := s.now()
	h, ok := s.hitOf(e, now, s.limitsInForce())
	if !ok {
		notFound()
		return
	}
	d := behaviourHitDetail{Hit: h, Requests: []eventSummary{}, Blocks: []behaviourBlock{}}
	if ip, err := netip.ParseAddr(h.IP); err == nil {
		win := time.Duration(max(h.WindowS, 60)) * time.Second
		rows, _, err := stored_events.ListEvents(r.Context(), s.store, stored_events.EventFilter{IP: ip.String(), From: e.Time.Add(-win), To: e.Time.Add(5 * time.Minute),
			Types: []string{events.RequestEvaluated, events.RequestBlocked}}, 0, 100)
		if err == nil {
			for _, x := range rows {
				d.Requests = append(d.Requests, eventSummaryOf(x))
			}
		}
		if blocks := s.blocks; blocks != nil {
			if b, ok := blocks.RunningFor(ip); ok {
				d.Blocks = append(d.Blocks, blockView(b))
			}
		}
		d.Allowlisted = s.allowlisted(ip)
	}
	writeJSON(w, 200, d)
}

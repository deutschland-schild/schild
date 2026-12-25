package impl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// v0.5 (FEAT-04): the alert feed of one website and the reason of a hit that
// was only observed (would_block / would_rate_limit).

var alertFilterDims = map[string]bool{"path": true, "country": true, "net_class": true, "asn": true, "rule": true, "bot_category": true}

// alertQuery is the validated query of listAlerts: range, limit and the one
// optional filter dimension.
type alertQuery struct {
	from, to time.Time
	limit    int
	raw      []string
	filter   *monitoring.Filter
}

// parseAlertQuery validates the query parameters of listAlerts and stops at
// the first invalid field (like q.failed).
func (s *DashboardService) parseAlertQuery(w http.ResponseWriter, r *http.Request) (alertQuery, bool) {
	q := &query{r: r}
	aq := alertQuery{from: q.time("from"), to: q.time("to"), limit: websites.MaxAlerts}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > websites.MaxAlerts {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/limit", Detail: "1 bis 50"})
		} else {
			aq.limit = n
		}
	}
	aq.raw = r.URL.Query()["filter"]
	fs, err := monitoring.ParseFilters(aq.raw)
	if err != nil || len(fs) > 1 {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/filter", Detail: "ein Filter: path, country, net_class, asn, rule oder bot_category"})
	}
	if err == nil && len(fs) == 1 {
		if !alertFilterDims[fs[0].Dim] {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/filter", Detail: "path, country, net_class, asn, rule oder bot_category"})
		}
		aq.filter = &fs[0]
	}
	if q.failed(w) {
		return aq, false
	}
	return aq, true
}

// applyAlertFilter puts the filter dimension into the store filter; none is
// true when nothing can match (bot categories are not part of local events
// yet, FEAT-11: nothing matches, nothing to read).
func applyAlertFilter(w http.ResponseWriter, f *monitoring.Filter, af *stored_events.AlertFilter) (none bool, ok bool) {
	if f == nil {
		return false, true
	}
	switch f.Dim {
	case "path":
		af.Path = f.Value
	case "country":
		af.Country = f.Value
	case "asn":
		n, err := strconv.ParseUint(f.Value, 10, 32)
		if err != nil {
			invalid(w, "Ungültige ASN.", dashboard.FieldError{Pointer: "#/query/filter", Detail: "Zahl"})
			return false, false
		}
		a := uint32(n)
		af.ASN = &a
	case "rule":
		af.Rule = f.Value
	case "net_class":
		class, err := netclass.Parse(f.Value)
		if err != nil {
			return true, true // no event has it
		}
		af.NetClass = class
	case "bot_category":
		return true, true
	}
	return false, true
}

func (s *DashboardService) listAlerts(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.website(w, r)
	if !ok {
		return
	}
	aq, ok := s.parseAlertQuery(w, r)
	if !ok {
		return
	}
	af := stored_events.AlertFilter{Site: ws.ID, From: aq.from, To: aq.to}
	none, ok := applyAlertFilter(w, aq.filter, &af)
	if !ok {
		return
	}
	ctx := r.Context()
	var rows []*stored_events.EventRow
	if !none {
		var err error
		rows, err = stored_events.AlertEvents(ctx, s.store, af, 500)
		if err != nil {
			s.internal(w, err)
			return
		}
	}
	out := websites.AlertFeed{Site: ws.ID, Items: []websites.AlertItem{}}
	if len(aq.raw) > 0 {
		out.Filters = aq.raw
	}
	key := s.pseudonymKey(ctx)
	rc := s.wouldBlockContext()
	fps := s.possibleFalsePositives(ws.ID) // FEAT-04 amendment (c), from the request ring
	for _, e := range rows {
		if len(out.Items) == aq.limit {
			break
		}
		var b alertBody
		_ = json.Unmarshal(e.Body, &b)
		it, ok := alertOf(e, &b, rc)
		if !ok {
			continue
		}
		if a, err := netip.ParseAddr(e.IP); err == nil && key != nil {
			it.ClientPseudonym = contractapi.ClientPseudonym(key, a)
		}
		if it.Kind == "waf" {
			it.PossibleFalsePositive = markFalsePositive(fps, it.Rules, it.Path)
		}
		out.Items = append(out.Items, it)
	}
	writeJSON(w, 200, out)
}

type alertBody struct {
	Data struct {
		Client struct {
			Geo events.Geo `json:"geo"`
		} `json:"client"`
		Scenario    string             `json:"scenario"`
		Mode        string             `json:"mode"`
		Action      string             `json:"action"`
		WouldAction string             `json:"would_action"`
		Reason      string             `json:"reason"`
		Route       string             `json:"route"`
		Incident    decisions.Incident `json:"incident"`
		// WouldBlockReason of a request event.
		WouldBlockReason string `json:"would_block_reason"`
	} `json:"data"`
}

// wouldBlockContext is what the would_block_reason of behaviour and rate-limit
// alerts is derived from: their events carry mode and reason, but not
// whether the gateway observed, so the current gateway mode stands in for
// it, and the learning period is read from the behaviour engine.
type wouldBlockContext struct {
	gatewayObserve bool
	learning       func(t time.Time) bool
}

func (s *DashboardService) wouldBlockContext() wouldBlockContext {
	rc := wouldBlockContext{learning: func(time.Time) bool { return false }}
	rc.gatewayObserve = s.core.Settings.Mode() == decide.ModeObserve
	if rules := s.rules; rules != nil {
		lu := rules.Rules().LearningUntil
		// Zero means an unknown first start, which keeps learning.
		rc.learning = func(t time.Time) bool { return lu.IsZero() || t.Before(lu) }
	}
	return rc
}

// behaviourWouldReason: why a behaviour hit that would have blocked
// (would_action block, action below it) was passed. Its event keeps mode
// observe when the gateway observes, so gateway_observe is the current
// gateway mode; learning is the stored reason or the learning period at
// the event's time; else the scenario observes (mode observe, or the old
// mode challenge of events before FEAT-05). An exempt client never has would_action
// block; allowlist and shared_address are mapped for completeness.
func behaviourWouldReason(t time.Time, mode, reason string, rc wouldBlockContext) string {
	var rs []string
	if rc.gatewayObserve {
		rs = append(rs, decide.ReasonGatewayObserve)
	}
	if reason == behaviourReasonLearning || (rc.learning != nil && rc.learning(t)) {
		rs = append(rs, decide.ReasonLearning)
	}
	if mode != config.BehaviourBlock || reason == "challenge_unavailable" {
		rs = append(rs, decide.ReasonScenarioObserve)
	}
	return decide.FirstReason(append(rs, exemptReason(reason))...)
}

// rateLimitWouldReason: why an exceeded rate limit was only observed.
// Rate limits act from day 0 (no learning); mode is observe when the limit
// or the gateway observes; reason names an exempt client.
func rateLimitWouldReason(mode, reason string, rc wouldBlockContext) string {
	var rs []string
	if rc.gatewayObserve {
		rs = append(rs, decide.ReasonGatewayObserve)
	}
	if mode != config.BehaviourBlock {
		rs = append(rs, decide.ReasonScenarioObserve)
	}
	return decide.FirstReason(append(rs, exemptReason(reason))...)
}

// exemptReason maps the behaviour reason of an exempt client.
func exemptReason(reason string) string {
	switch reason {
	case behaviourReasonAllowlisted, behaviourReasonReleased:
		return decide.ReasonAllowlist
	case behaviourReasonNetClass:
		return decide.ReasonSharedAddress
	}
	return ""
}

// validReason keeps a stored would_block_reason only when the contract
// knows it.
func validReason(r string) string {
	if r != "" && decide.FirstReason(r) == r {
		return r
	}
	return ""
}

// alertOf maps a detection event to an AlertItem.
func alertOf(e *stored_events.EventRow, b *alertBody, rc wouldBlockContext) (websites.AlertItem, bool) {
	it := websites.AlertItem{T: timeText(e.Time), EventID: e.ID, Path: e.Path, Incident: e.Incident}
	if countryPattern.MatchString(e.Country) {
		it.Country = e.Country
	}
	if nc := b.Data.Client.Geo.NetClass; !nc.IsZero() {
		it.NetClass = nc
	}
	var ok bool
	switch e.Type {
	case events.RequestBlocked, events.RequestEvaluated:
		ok = alertWAF(&it, e, b, rc)
	case events.BehaviourTriggered:
		ok = alertBehaviour(&it, e, b, rc)
	case events.RateLimitExceeded:
		ok = alertRateLimit(&it, b, rc)
	}
	if !ok {
		return it, false
	}
	if len(it.Path) > 512 || strings.ContainsFunc(it.Path, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		it.Path = ""
	}
	if !it.Incident.IsZero() && !it.Incident.WellFormed() {
		it.Incident = decisions.Incident{}
	}
	return it, true
}

// alertWAF fills the fields of a WAF hit; false when the event carries no
// rule (nothing to show as a WAF alert).
func alertWAF(it *websites.AlertItem, e *stored_events.EventRow, b *alertBody, rc wouldBlockContext) bool {
	if len(e.Rules) == 0 {
		return false
	}
	it.Kind, it.Outcome = "waf", "blocked"
	if e.Outcome == "would_block" {
		it.Outcome = "would_block"
		it.WouldBlockReason = validReason(b.Data.WouldBlockReason)
	}
	it.Category = websites.RuleCategory(e.Rules[0])
	for _, r := range e.Rules {
		if len(it.Rules) < 3 && len(r) <= 32 {
			it.Rules = append(it.Rules, r)
		}
	}
	return true
}

// alertBehaviour fills the fields of a behaviour hit; false when it neither
// blocked nor had would_action block.
func alertBehaviour(it *websites.AlertItem, e *stored_events.EventRow, b *alertBody, rc wouldBlockContext) bool {
	it.Kind, it.Category, it.Scenario = "behaviour", "behaviour", b.Data.Scenario
	switch {
	case b.Data.Action == "block":
		it.Outcome = "blocked"
	case b.Data.WouldAction == "block":
		it.Outcome = "would_block"
		it.WouldBlockReason = behaviourWouldReason(e.Time, b.Data.Mode, b.Data.Reason, rc)
	default:
		return false
	}
	if it.Path == "" {
		it.Path = b.Data.Route
	}
	if it.Incident.IsZero() {
		it.Incident = b.Data.Incident
	}
	return true
}

// alertRateLimit fills the fields of an exceeded rate limit (observed or
// enforced).
func alertRateLimit(it *websites.AlertItem, b *alertBody, rc wouldBlockContext) bool {
	it.Kind, it.Category = "rate_limit", "rate_limit"
	if b.Data.Action == "observe" {
		it.Outcome = "would_rate_limit"
		it.WouldBlockReason = rateLimitWouldReason(b.Data.Mode, b.Data.Reason, rc)
	} else {
		it.Outcome = "rate_limited"
	}
	if it.Path == "" {
		it.Path = b.Data.Route
	}
	return true
}

func (s *DashboardService) pseudonymKey(ctx context.Context) []byte {
	k, err := s.store.PseudonymKey(ctx)
	if err != nil {
		return nil
	}
	return k
}

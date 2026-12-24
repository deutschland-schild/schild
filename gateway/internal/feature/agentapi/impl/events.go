package impl

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// Events and incidents for agents: bounded time windows by index range,
// newest first, cursor pagination, at most 10000 rows read per request. A client
// appears as keyed pseudonym, as /24 or /48, and with the address as it is stored.

var (
	eventTypePattern = regexp.MustCompile(`^schild\.[a-z]+\.[a-z_]+\.v1$`)
	uuidPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	incidentPattern  = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)
	outcomes         = map[string]bool{"passed": true, "blocked": true, "would_block": true}
)

type eventGeoBody struct {
	Country  string `json:"country"`
	ASN      uint32 `json:"asn"`
	ASOrg    string `json:"as_org"`
	NetClass string `json:"net_class"`
}

type eventCrowdsecBody struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Label   string   `json:"label"`
	CVEs    []string `json:"cves"`
}

type eventRuleBody struct {
	ID         int                `json:"id"`
	Repository string             `json:"repository"`
	Msg        string             `json:"msg"`
	Severity   string             `json:"severity"`
	Crowdsec   *eventCrowdsecBody `json:"crowdsec"`
}

type eventBody struct {
	Data struct {
		Client struct {
			Geo eventGeoBody `json:"geo"`
		} `json:"client"`
		Rules      []eventRuleBody `json:"rules"`
		Sampled    bool            `json:"sampled"`
		DurationMS *float64        `json:"duration_ms"`
		WAFMS      *float64        `json:"waf_ms"`
		// WouldBlockReason, request events only.
		WouldBlockReason string `json:"would_block_reason"`
	} `json:"data"`
}

var countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)
var netClasses = map[string]bool{"residential": true, "mobile": true, "cgnat": true, "hosting": true, "business": true, "education": true,
	"government": true, "tor": true, "vpn": true, "proxy": true, "unknown": true}

func (s *AgentAPIService) listEvents(w http.ResponseWriter, r *http.Request) {
	from, to, ok := parseTimeRange(w, r, contractapi.EventWindow)
	if !ok {
		return
	}
	limit, ok := parseLimit(w, r)
	if !ok {
		return
	}
	f, ok := s.parseEventFilter(w, r)
	if !ok {
		return
	}
	addr, ok := parseAddress(w, r)
	if !ok {
		return
	}
	bms, bseq, err := parseCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeInvalidParameter(w, "cursor", "bad cursor")
		return
	}
	seq, _ := strconv.ParseInt(bseq, 10, 64)
	page := contractapi.EventPage{Items: []contractapi.Event{}}
	scanned, more := 0, false
	for {
		chunk := min(1000, contractapi.MaxScanRows-scanned)
		rows, err := stored_events.EventsInRange(r.Context(), s.store, from, to, f.site, bms, seq, chunk)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", "")
			return
		}
		full := false
		for _, e := range rows {
			scanned++
			bms, seq = e.Time.UnixMilli(), e.Seq
			if !f.matchesRow(e) || (addr.IsValid() && address(e.IP) != addr.String()) {
				continue
			}
			ev := s.event(e, false)
			if !f.matchesEvent(ev) {
				continue
			}
			page.Items = append(page.Items, ev)
			if full = len(page.Items) == limit; full {
				break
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
		call := fmt.Sprintf("%d_%d", bms, seq)
		page.NextCursor = &call
	}
	if call, ok := r.Context().Value(agentCallKey{}).(*agentCall); ok {
		call.rows = scanned
	}
	writeJSON(w, page)
}

func (s *AgentAPIService) getEvent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeProblem(w, http.StatusNotFound, "not_found", "No such event.")
		return
	}
	e, err := stored_events.GetEvent(r.Context(), s.store, id)
	if err != nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No such event.")
		return
	}
	writeJSON(w, s.event(e, true))
}

type agentEventFilter struct {
	typ         string
	outcome     string
	site        string
	netClass    string
	hasMinScore bool
	minScore    int
}

func (s *AgentAPIService) parseEventFilter(w http.ResponseWriter, r *http.Request) (agentEventFilter, bool) {
	q := r.URL.Query()
	var f agentEventFilter
	f.typ = q.Get("type")
	f.outcome = q.Get("outcome")
	f.netClass = q.Get("net_class")
	site, ok := s.parseWebsite(w, r)
	if !ok {
		return f, false
	}
	f.site = site
	if f.typ != "" && !eventTypePattern.MatchString(f.typ) {
		writeInvalidParameter(w, "type", "event type")
		return f, false
	}
	if f.outcome != "" && !outcomes[f.outcome] {
		writeInvalidParameter(w, "outcome", "passed, blocked or would_block")
		return f, false
	}
	if f.netClass != "" && !netClasses[f.netClass] {
		writeInvalidParameter(w, "net_class", "known net class")
		return f, false
	}
	if v := q.Get("min_score"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10000 {
			writeInvalidParameter(w, "min_score", "0 to 10000")
			return f, false
		}
		f.hasMinScore, f.minScore = true, n
	}
	return f, true
}

func (f agentEventFilter) matchesRow(e *stored_events.EventRow) bool {
	if f.typ != "" && e.Type != f.typ {
		return false
	}
	if f.outcome != "" && e.Outcome != f.outcome {
		return false
	}
	if f.site != "" && e.Site != f.site {
		return false
	}
	if f.hasMinScore && e.Score < f.minScore {
		return false
	}
	return true
}

func (f agentEventFilter) matchesEvent(ev contractapi.Event) bool {
	if f.netClass != "" {
		if ev.Geo == nil || ev.Geo.NetClass != f.netClass {
			return false
		}
	}
	return true
}

func (s *AgentAPIService) event(e *stored_events.EventRow, detail bool) contractapi.Event {
	out := contractapi.Event{ID: e.ID, Time: formatTime(e.Time), Type: e.Type, Score: e.Score, Incident: e.Incident, Site: e.Site}
	if outcomes[e.Outcome] {
		out.Outcome = e.Outcome
	}
	s.addEventClient(&out, e)
	out.Method = eventMethod(e.Method)
	out.Host = contractapi.Sanitize(e.Host, contractapi.MaxHost)
	out.Path = contractapi.Sanitize(e.Path, contractapi.MaxPath)
	out.UserAgent = contractapi.Sanitize(e.UA, contractapi.MaxUserAgent)
	if e.Status >= 100 && e.Status <= 599 {
		out.Status = e.Status
	}
	out.Rules = eventRules(e.Rules)
	if !strings.HasPrefix(e.Type, "schild.request.") && e.Summary != "" {
		out.Summary = contractapi.Sanitize(e.Summary, 300)
	}
	if !incidentPattern.MatchString(out.Incident) {
		out.Incident = ""
	}
	var b eventBody
	if json.Unmarshal(e.Body, &b) == nil {
		s.addEventBody(&out, &b, detail)
	}
	return out
}

// addEventClient adds the client pseudonym, network and stored address of e.
func (s *AgentAPIService) addEventClient(out *contractapi.Event, e *stored_events.EventRow) {
	out.ClientPseudonym, out.ClientNet = s.pseudonymAndNetwork(e.IP)
	out.IP = address(e.IP)
}

// pseudonymAndNetwork are those of a stored address (empty when it
// was truncated beyond /24 or /48 or is missing).
func (s *AgentAPIService) pseudonymAndNetwork(ip string) (pseudonym, network string) {
	if ip == "" {
		return "", ""
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		return contractapi.ClientPseudonym(s.pseudonymKey, a), contractapi.ClientNet(a)
	}
	if p, err := netip.ParsePrefix(ip); err == nil {
		a := p.Addr().Unmap()
		if (a.Is4() && p.Bits() >= 24) || (a.Is6() && p.Bits() >= 48) {
			return "", contractapi.ClientNet(a)
		}
	}
	return "", ""
}

// address returns a stored client address for an answer: a full address, or
// the prefix it was cut to after retention.raw_ip_days; anything else is left out.
func address(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		return a.Unmap().WithZone("").String()
	}
	if p, err := netip.ParsePrefix(ip); err == nil {
		return p.String()
	}
	return ""
}

// eventMethod keeps an uppercase HTTP method, "" for anything else.
func eventMethod(m string) string {
	if m != "" && len(m) <= 16 && strings.ToUpper(m) == m {
		return m
	}
	return ""
}

// eventRules keeps at most 128 rule ids of at most 32 bytes.
func eventRules(in []string) []string {
	var out []string
	for _, r := range in {
		if len(out) < 128 && len(r) <= 32 {
			out = append(out, r)
		}
	}
	return out
}

// addEventBody adds the fields of the JSON body of e: geo, sampling,
// would_block reason, timing, and in detail the rule matches.
func (s *AgentAPIService) addEventBody(out *contractapi.Event, b *eventBody, detail bool) {
	d := b.Data
	out.Geo = d.Client.Geo.geo()
	out.Sampled = d.Sampled
	if out.Outcome == "would_block" && strings.HasPrefix(out.Type, "schild.request.") && slices.Contains(events.WouldBlockReasons, d.WouldBlockReason) {
		out.WouldBlockReason = d.WouldBlockReason
	}
	if d.DurationMS != nil && *d.DurationMS >= 0 {
		out.DurationMS = d.DurationMS
	}
	if d.WAFMS != nil && *d.WAFMS >= 0 {
		out.WAFMS = d.WAFMS
	}
	if detail {
		out.Matches = eventMatches(d.Rules)
	}
}

// geo is the Geo of the contract, nil when the country code is not valid; an
// unknown net class reads as "unknown".
func (g eventGeoBody) geo() *contractapi.Geo {
	if !countryPattern.MatchString(g.Country) {
		return nil
	}
	nc := g.NetClass
	if !netClasses[nc] {
		nc = "unknown"
	}
	return &contractapi.Geo{Country: g.Country, ASN: g.ASN, ASOrg: contractapi.Sanitize(g.ASOrg, 256), NetClass: nc}
}

// eventMatches turns the rules of a detail answer into matches: at most 128,
// of the repositories crs, local and crowdsec.
func eventMatches(in []eventRuleBody) []contractapi.RuleMatch {
	var out []contractapi.RuleMatch
	for _, m := range in {
		if len(out) == 128 {
			break
		}
		match, ok := m.match()
		if ok {
			out = append(out, match)
		}
	}
	return out
}

// match is the RuleMatch of the contract; false when the id or repository is
// not allowed or the crowdsec details are missing.
func (m eventRuleBody) match() (contractapi.RuleMatch, bool) {
	id := strconv.Itoa(m.ID)
	if len(id) > 32 {
		return contractapi.RuleMatch{}, false
	}
	repo := m.Repository
	if repo != "crs" && repo != "local" && repo != "crowdsec" {
		return contractapi.RuleMatch{}, false
	}
	match := contractapi.RuleMatch{ID: id, Repository: repo, Msg: contractapi.Sanitize(m.Msg, contractapi.MaxRuleMsg), Severity: trimTo(m.Severity, 16)}
	if repo == "crowdsec" {
		if m.Crowdsec == nil {
			return contractapi.RuleMatch{}, false
		}
		match.ID = strconv.Itoa(crowdsec.BaseID(m.Crowdsec.Name))
		match.Crowdsec = &contractapi.CrowdsecRule{Name: m.Crowdsec.Name, Version: m.Crowdsec.Version, Label: contractapi.Sanitize(m.Crowdsec.Label, 128), CVEs: m.Crowdsec.CVEs}
	}
	return match, true
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

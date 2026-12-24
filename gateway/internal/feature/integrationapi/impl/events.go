package impl

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/events"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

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

// EventPage is the answer of listEvents.
type EventPage struct {
	Items      []Event `json:"items"`
	NextCursor *string `json:"next_cursor"`
	// ScanCapped: the gateway read as many rows as one call may and found
	// fewer items than asked for; continue with next_cursor.
	ScanCapped bool `json:"scan_capped"`
}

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
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)
	outcomes       = map[string]bool{"passed": true, "blocked": true, "would_block": true}
	netClasses     = map[string]bool{"residential": true, "mobile": true, "cgnat": true, "hosting": true, "business": true, "education": true,
		"government": true, "tor": true, "vpn": true, "proxy": true, "unknown": true}
)

var incidentPattern = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)

// eventRule is one rule the engine reported in the stored body of an event.
type eventRule struct {
	ID         int    `json:"id"`
	Repository string `json:"repository"`
	Msg        string `json:"msg"`
	Severity   string `json:"severity"`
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
		Rules            []eventRule `json:"rules"`
		WouldBlockReason string      `json:"would_block_reason"`
	} `json:"data"`
}

// eventQuery holds the filters of listEvents, validated.
type eventQuery struct {
	from, to time.Time
	limit    int
	kind     string
	outcome  string
	incident string
	bms, seq int64
}

func (s *IntegrationAPIService) listEvents(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	q, ok := s.parseEventQuery(w, r, s.now())
	if !ok {
		return
	}
	page := EventPage{Items: []Event{}}
	if !q.from.Before(q.to) {
		writeJSON(w, page)
		return
	}
	s.scanEvents(w, r, session, &q, &page)
	writeJSON(w, page)
}

func (s *IntegrationAPIService) getEvent(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	e := s.ownEvent(r.Context(), session, r.PathValue("event"))
	if e == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No such event of this website.")
		return
	}
	writeJSON(w, s.event(session, e, true))
}

// ownEvent returns an event of the session's website. An id of another
// website, of an event that is no event of this API, of an event before the
// website's data_from and an id nobody knows are the same: nil.
func (s *IntegrationAPIService) ownEvent(ctx context.Context, session *contract.Claims, id string) *store.EventRow {
	if !uuidPattern.MatchString(id) {
		return nil
	}
	e, err := s.store.GetEvent(ctx, id)
	if err != nil || e.Site != session.Website {
		return nil
	}
	if _, shown := eventTypes[e.Type]; !shown {
		return nil
	}
	if e.Time.Before(s.dataFrom(ctx, session.Website)) {
		return nil
	}
	return e
}

// eventRange reads and checks the time range of listEvents: at most
// contract.EventWindow, cut to the website's data_from.
func (s *IntegrationAPIService) eventRange(w http.ResponseWriter, r *http.Request, now time.Time) (from, to time.Time, ok bool) {
	q := r.URL.Query()
	to = now
	if v := q.Get("to"); v != "" {
		var err error
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			writeInvalidParameter(w, "to", "RFC 3339 time")
			return
		}
	}
	from = to.Add(-contract.EventWindow)
	if v := q.Get("from"); v != "" {
		var err error
		if from, err = time.Parse(time.RFC3339, v); err != nil {
			writeInvalidParameter(w, "from", "RFC 3339 time")
			return
		}
	}
	if !from.Before(to) || to.Sub(from) > contract.EventWindow {
		writeInvalidParameter(w, "from", "to - from is positive and at most 24 h")
		return
	}
	if df := s.dataFrom(r.Context(), callerOf(r).session.Website); from.Before(df) {
		from = df
	}
	return from, to, true
}

// parseEventQuery reads every parameter of listEvents. ok is false when the
// answer was written.
func (s *IntegrationAPIService) parseEventQuery(w http.ResponseWriter, r *http.Request, now time.Time) (q eventQuery, ok bool) {
	var err error
	if q.from, q.to, ok = s.eventRange(w, r, now); !ok {
		return q, false
	}
	raw := r.URL.Query()
	q.limit = 50
	if v := raw.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > contract.MaxRows {
			writeInvalidParameter(w, "limit", "1 to 200")
			return q, false
		}
		q.limit = n
	}
	q.kind, q.outcome, q.incident = raw.Get("kind"), raw.Get("outcome"), raw.Get("incident")
	if q.kind != "" && !slices.Contains([]string{"request", "block", "unblock", "behaviour", "rate_limit"}, q.kind) {
		writeInvalidParameter(w, "kind", "request, block, unblock, behaviour or rate_limit")
		return q, false
	}
	if q.outcome != "" && !outcomes[q.outcome] {
		writeInvalidParameter(w, "outcome", "passed, blocked or would_block")
		return q, false
	}
	if q.incident != "" && !incidentPattern.MatchString(q.incident) {
		writeInvalidParameter(w, "incident", "an incident number as the block page shows it, e.g. K7QM-2D4X")
		return q, false
	}
	if cur := raw.Get("cursor"); cur != "" {
		a, b, ok := strings.Cut(cur, "_")
		q.bms, err = strconv.ParseInt(a, 10, 64)
		var err2 error
		q.seq, err2 = strconv.ParseInt(b, 10, 64)
		if !ok || err != nil || err2 != nil || q.bms <= 0 || len(cur) > 64 {
			writeInvalidParameter(w, "cursor", "the next_cursor of the page before")
			return q, false
		}
	}
	return q, true
}

// matches reports whether an event row of the website passes the filters.
func (q eventQuery) matches(e *store.EventRow, website string) bool {
	k, shown := eventTypes[e.Type]
	if !shown || e.Site != website {
		return false
	}
	return (q.kind == "" || k == q.kind) && (q.outcome == "" || e.Outcome == q.outcome) && (q.incident == "" || e.Incident == q.incident)
}

// scanEvents reads the event rows of the website in chunks until the page
// is full, the rows are exhausted or the scan budget is used up, and sets
// next_cursor and scan_capped on the page.
func (s *IntegrationAPIService) scanEvents(w http.ResponseWriter, r *http.Request, session *contract.Claims, q *eventQuery, page *EventPage) {
	scanned, more := 0, false
	for {
		chunk := min(1000, contractapi.MaxScanRows-scanned)
		// The website is part of the query: no row of another website is
		// read, so none can be counted, timed or answered.
		rows, err := s.store.EventsInRange(r.Context(), q.from, q.to, session.Website, q.bms, q.seq, chunk)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", "")
			return
		}
		scanned += len(rows)
		full := s.collectEvents(session, q, rows, page)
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
		cur := strconv.FormatInt(q.bms, 10) + "_" + strconv.FormatInt(q.seq, 10)
		page.NextCursor = &cur
	}
}

// collectEvents adds the rows that pass the filters to the page. It moves
// the cursor past every row it reads and reports whether the page is full.
func (s *IntegrationAPIService) collectEvents(session *contract.Claims, q *eventQuery, rows []*store.EventRow, page *EventPage) bool {
	for _, e := range rows {
		q.bms, q.seq = e.Time.UnixMilli(), e.Seq
		if !q.matches(e, session.Website) {
			continue
		}
		page.Items = append(page.Items, s.event(session, e, false))
		if len(page.Items) == q.limit {
			return true
		}
	}
	return false
}

func (s *IntegrationAPIService) event(session *contract.Claims, e *store.EventRow, detail bool) Event {
	out := Event{ID: e.ID, Time: formatTime(e.Time), Kind: eventTypes[e.Type], Score: e.Score, Rules: []string{}}
	if outcomes[e.Outcome] {
		out.Outcome = e.Outcome
	}
	out.Client = s.clientSeenBy(session, e.IP)
	out.Method = eventMethod(e.Method)
	out.Host = sanitize(e.Host, contractapi.MaxHost)
	out.Path = sanitize(e.Path, contractapi.MaxPath)
	out.UserAgent = sanitize(e.UA, contractapi.MaxUserAgent)
	if e.Status >= 100 && e.Status <= 599 {
		out.Status = e.Status
	}
	out.Rules = eventRules(e.Rules)
	if incidentPattern.MatchString(e.Incident) {
		out.Incident = e.Incident
	}
	if out.Kind != "request" && e.Summary != "" {
		out.Summary = sanitize(e.Summary, 300)
	}
	eventBodyInto(&out, e.Body, detail)
	return out
}

// clientSeenBy is what a session sees of a client address: its network (/24,
// /48) and a pseudonym of this website, and the address itself only in a
// session with addresses full. An address the gateway no longer keeps is
// nothing.
func (s *IntegrationAPIService) clientSeenBy(session *contract.Claims, ip string) Client {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Client{}
	}
	out := Client{Network: contractapi.ClientNet(a), Pseudonym: contractapi.ClientPseudonym(s.pseudonymKey(session.Website), a)}
	if session.Addresses == contract.AddressesFull {
		out.Address = a.Unmap().String()
	}
	return out
}

// pseudonymKey is the key of the client pseudonyms of one website, derived
// from the gateway's key: two websites cannot compare their visitors.
func (s *IntegrationAPIService) pseudonymKey(website string) []byte {
	mac := hmac.New(sha256.New, s.gatewayPseudonymKey)
	mac.Write([]byte("schild-integration-website-v1\x00" + website))
	return mac.Sum(nil)
}

// eventMethod is the method of an event: text if it is an upper-case HTTP
// method of at most 16 characters, absent otherwise.
func eventMethod(method string) string {
	if method == "" || len(method) > 16 || strings.ToUpper(method) != method {
		return ""
	}
	return sanitize(method, 16)
}

// eventRules escapes the rule ids of an event: at most 128, each at most
// 32 characters.
func eventRules(rules []string) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		if len(out) < 128 && len(r) <= 32 {
			out = append(out, sanitize(r, 32))
		}
	}
	return out
}

// eventBodyInto reads the stored body of an event (geo data, rule matches)
// into the answer. detail asks for the rule matches of getEvent.
func eventBodyInto(out *Event, body []byte, detail bool) {
	var b eventBody
	if json.Unmarshal(body, &b) != nil {
		return
	}
	g := b.Data.Client.Geo
	if countryPattern.MatchString(g.Country) {
		nc := g.NetClass
		if !netClasses[nc] {
			nc = "unknown"
		}
		out.Client.Country, out.Client.ASN, out.Client.ASOrg, out.Client.NetClass = g.Country, g.ASN, sanitize(g.ASOrg, 256), nc
	}
	if out.Outcome == "would_block" && out.Kind == "request" && slices.Contains(events.WouldBlockReasons, b.Data.WouldBlockReason) {
		out.WouldBlockReason = b.Data.WouldBlockReason
	}
	if detail {
		out.Matches = eventMatches(b.Data.Rules)
	}
}

// eventMatches turns the rules of a stored event into the matches of
// getEvent: at most 128, from the repositories this API knows. A rule of
// the operator names no message (its text is the operator's); a rule that
// createException cannot take says why.
func eventMatches(rules []eventRule) []Match {
	var out []Match
	for _, m := range rules {
		if len(out) == 128 {
			break
		}
		repo := m.Repository
		if repo != "crs" && repo != "local" && repo != "crowdsec" {
			continue
		}
		id := strconv.Itoa(m.ID)
		x := Match{ID: id, Repository: repo, Message: sanitize(m.Msg, contractapi.MaxRuleMsg), Severity: sanitize(m.Severity, 16), Exception: "yes"}
		switch {
		case repo == "local":
			// A rule of the operator: its text is the operator's.
			x.Exception, x.Message = "local_rule", ""
		case repo != "crs" || !contractapi.ExceptionRuleID(contractapi.ExceptionCRS, id):
			x.Exception = "not_crs"
		}
		out = append(out, x)
	}
	return out
}

package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// Events and incidents for agents: bounded time windows by index range,
// newest first, cursor pagination, at most 10000 rows read per request. No
// full IP address: clients appear as keyed pseudonym and /24 or /48.

var (
	typeRe     = regexp.MustCompile(`^schild\.[a-z]+\.[a-z_]+\.v1$`)
	uuidRe     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	incidentRe = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)
	outcomes   = map[string]bool{"passed": true, "blocked": true, "would_block": true}
)

func invalid(w http.ResponseWriter, param, detail string) {
	Problem(w, http.StatusBadRequest, "invalid", param+": "+detail)
}

// window parses the required from/to of a list operation.
func window(w http.ResponseWriter, r *http.Request, maxSpan time.Duration) (from, to time.Time, ok bool) {
	q := r.URL.Query()
	var err error
	if from, err = time.Parse(time.RFC3339, q.Get("from")); err != nil {
		invalid(w, "from", "required RFC 3339 time")
		return
	}
	if to, err = time.Parse(time.RFC3339, q.Get("to")); err != nil {
		invalid(w, "to", "required RFC 3339 time")
		return
	}
	if !from.Before(to) || to.Sub(from) > maxSpan {
		Problem(w, http.StatusBadRequest, "invalid", fmt.Sprintf("to - from must be positive and at most %s", maxSpan))
		return
	}
	return from, to, true
}

func limitOf(w http.ResponseWriter, r *http.Request) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return 50, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > contractapi.MaxRows {
		invalid(w, "limit", "1 to 200")
		return 0, false
	}
	return n, true
}

// cursor "<ms>_<seq or id>".
func parseCursor(c string) (int64, string, error) {
	if c == "" {
		return 0, "", nil
	}
	a, b, ok := strings.Cut(c, "_")
	n, err := strconv.ParseInt(a, 10, 64)
	if !ok || err != nil || n <= 0 || len(c) > 256 {
		return 0, "", errors.New("bad cursor")
	}
	return n, b, nil
}

// client returns pseudonym and network of a stored address (empty when it
// was truncated beyond /24 or /48 or is missing).
func (s *Server) client(ip string) (pseudonym, network string) {
	if ip == "" {
		return "", ""
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		return contractapi.ClientPseudonym(s.key, a), contractapi.ClientNet(a)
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

// addressParam reads the ip filter; ok false: answered with 400.
func addressParam(w http.ResponseWriter, r *http.Request) (a netip.Addr, ok bool) {
	v := r.URL.Query().Get("ip")
	if v == "" {
		return a, true
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		invalid(w, "ip", "an IPv4 or IPv6 address")
		return a, false
	}
	return a.Unmap().WithZone(""), true
}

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

var countryRe = regexp.MustCompile(`^[A-Z]{2}$`)
var netClasses = map[string]bool{"residential": true, "mobile": true, "cgnat": true, "hosting": true, "business": true, "education": true,
	"government": true, "tor": true, "vpn": true, "proxy": true, "unknown": true}

func (s *Server) event(e *store.EventRow, detail bool) contractapi.Event {
	out := contractapi.Event{ID: e.ID, Time: ts(e.Time), Type: e.Type, Score: e.Score, Incident: e.Incident, Site: e.Site}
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
	if !incidentRe.MatchString(out.Incident) {
		out.Incident = ""
	}
	var b eventBody
	if json.Unmarshal(e.Body, &b) == nil {
		s.addEventBody(&out, &b, detail)
	}
	return out
}

// addEventClient adds the client pseudonym, network and stored address of e.
func (s *Server) addEventClient(out *contractapi.Event, e *store.EventRow) {
	out.ClientPseudonym, out.ClientNet = s.client(e.IP)
	out.IP = address(e.IP)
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
func (s *Server) addEventBody(out *contractapi.Event, b *eventBody, detail bool) {
	d := b.Data
	out.Geo = eventGeo(d.Client.Geo)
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

// eventGeo is the geo of an event when its country code is valid; an
// unknown net class reads as "unknown".
func eventGeo(g eventGeoBody) *contractapi.Geo {
	if !countryRe.MatchString(g.Country) {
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
		match, ok := eventMatch(m)
		if ok {
			out = append(out, match)
		}
	}
	return out
}

// eventMatch is one rule match; false when its id or repository is not
// allowed or its crowdsec details are missing.
func eventMatch(m eventRuleBody) (contractapi.RuleMatch, bool) {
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

type agentEventFilter struct {
	typ         string
	outcome     string
	site        string
	netClass    string
	hasMinScore bool
	minScore    int
}

func (s *Server) parseEventFilter(w http.ResponseWriter, r *http.Request) (agentEventFilter, bool) {
	q := r.URL.Query()
	var f agentEventFilter
	f.typ = q.Get("type")
	f.outcome = q.Get("outcome")
	f.netClass = q.Get("net_class")
	site, ok := s.siteParam(w, r)
	if !ok {
		return f, false
	}
	f.site = site
	if f.typ != "" && !typeRe.MatchString(f.typ) {
		invalid(w, "type", "event type")
		return f, false
	}
	if f.outcome != "" && !outcomes[f.outcome] {
		invalid(w, "outcome", "passed, blocked or would_block")
		return f, false
	}
	if f.netClass != "" && !netClasses[f.netClass] {
		invalid(w, "net_class", "known net class")
		return f, false
	}
	if v := q.Get("min_score"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10000 {
			invalid(w, "min_score", "0 to 10000")
			return f, false
		}
		f.hasMinScore, f.minScore = true, n
	}
	return f, true
}

func (f agentEventFilter) matchesRow(e *store.EventRow) bool {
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

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	from, to, ok := window(w, r, contractapi.EventWindow)
	if !ok {
		return
	}
	limit, ok := limitOf(w, r)
	if !ok {
		return
	}
	f, ok := s.parseEventFilter(w, r)
	if !ok {
		return
	}
	addr, ok := addressParam(w, r)
	if !ok {
		return
	}
	bms, bseq, err := parseCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		invalid(w, "cursor", "bad cursor")
		return
	}
	seq, _ := strconv.ParseInt(bseq, 10, 64)
	page := contractapi.EventPage{Items: []contractapi.Event{}}
	scanned, more := 0, false
	for {
		chunk := min(1000, contractapi.MaxScanRows-scanned)
		rows, err := s.St.EventsInRange(r.Context(), from, to, f.site, bms, seq, chunk)
		if err != nil {
			Problem(w, http.StatusInternalServerError, "internal", "")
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
		c := fmt.Sprintf("%d_%d", bms, seq)
		page.NextCursor = &c
	}
	if c, ok := r.Context().Value(ctxKey{}).(*callInfo); ok {
		c.rows = scanned
	}
	writeJSON(w, page)
}

// maxEventStreamSubscribers caps open /events/stream SSE connections.
const maxEventStreamSubscribers = 16

// eventStreamWriteTimeout bounds each SSE write+flush so a half-open or stalled
// connection (e.g. a dropped SSH tunnel) cannot hold a subscriber slot forever.
const eventStreamWriteTimeout = 10 * time.Second

func (s *Server) acquireEventStream() bool {
	s.eventSubsMu.Lock()
	defer s.eventSubsMu.Unlock()
	if s.eventSubs >= maxEventStreamSubscribers {
		return false
	}
	s.eventSubs++
	return true
}

func (s *Server) releaseEventStream() {
	s.eventSubsMu.Lock()
	s.eventSubs--
	s.eventSubsMu.Unlock()
}

func writeAgentSSEEvent(w http.ResponseWriter, ev contractapi.Event) bool {
	b, err := json.Marshal(ev)
	if err != nil {
		return true
	}
	if _, err := fmt.Fprintf(w, "id: %s\nevent: event\ndata: %s\n\n", ev.ID, b); err != nil {
		return false
	}
	return true
}

// writeSSEFlush bounds fn + Flush with eventStreamWriteTimeout and clears the
// write deadline afterwards so idle periods between keep-alives are unaffected.
func writeSSEFlush(rc *http.ResponseController, fn func() error) bool {
	_ = rc.SetWriteDeadline(time.Now().Add(eventStreamWriteTimeout))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	if err := fn(); err != nil {
		return false
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return false
	}
	return true
}

// streamEvents streams filtered live AgentEvent objects over SSE.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request) {
	f, ok := s.parseEventFilter(w, r)
	if !ok {
		return
	}
	lastID := r.Header.Get("Last-Event-ID")
	if lastID != "" && !uuidRe.MatchString(lastID) {
		invalid(w, "Last-Event-ID", "UUID v4")
		return
	}
	if s.Events == nil {
		Problem(w, http.StatusNotFound, "not_found", "Live event streaming is not available on this gateway.")
		return
	}
	if !s.acquireEventStream() {
		w.Header().Set("Retry-After", "5")
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many concurrent event stream subscribers.")
		return
	}
	defer s.releaseEventStream()

	ctx := r.Context()
	changed, unsubscribe := s.Events.Bus().Subscribe()
	defer unsubscribe()

	through, err := s.St.MaxSeq(ctx)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "")
		return
	}
	cursor := through
	if lastID != "" {
		e, err := s.St.GetEvent(ctx, lastID)
		switch {
		case err == nil:
			cursor = e.Seq
			// Cap replay to the newest 1000 sequence numbers when Last-Event-ID is very old.
			if through-cursor > 1000 {
				cursor = through - 1000
			}
		case !errors.Is(err, store.ErrNotFound):
			Problem(w, http.StatusInternalServerError, "internal", "")
			return
		}
	}

	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if !writeSSEFlush(rc, func() error {
		_, err := w.Write([]byte("retry: 3000\n\n"))
		return err
	}) {
		return
	}

	every := s.streamCheck
	if every <= 0 {
		every = streamRecheck
	}
	keep := time.NewTicker(every)
	defer keep.Stop()

	storeFilter := store.EventFilter{Type: f.typ, Outcome: f.outcome, Site: f.site}
	const pageSize = 128
	for {
		select {
		case <-ctx.Done():
			return
		case <-keep.C:
			if !writeSSEFlush(rc, func() error {
				_, err := w.Write([]byte(": keep-alive\n\n"))
				return err
			}) {
				return
			}
		default:
		}
		if cursor < through {
			rows, err := s.St.EventsAfter(ctx, storeFilter, cursor, through, pageSize)
			if err != nil {
				return
			}
			wrote := false
			_ = rc.SetWriteDeadline(time.Now().Add(eventStreamWriteTimeout))
			for _, row := range rows {
				cursor = row.Seq
				if ctx.Err() != nil {
					_ = rc.SetWriteDeadline(time.Time{})
					return
				}
				if !f.matchesRow(row) {
					continue
				}
				ev := s.event(row, false)
				if !f.matchesEvent(ev) {
					continue
				}
				if !writeAgentSSEEvent(w, ev) {
					_ = rc.SetWriteDeadline(time.Time{})
					return
				}
				wrote = true
			}
			if len(rows) < pageSize {
				cursor = through
			}
			if wrote {
				if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
					_ = rc.SetWriteDeadline(time.Time{})
					return
				}
			}
			_ = rc.SetWriteDeadline(time.Time{})
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-keep.C:
			if !writeSSEFlush(rc, func() error {
				_, err := w.Write([]byte(": keep-alive\n\n"))
				return err
			}) {
				return
			}
		case <-changed:
			through, err = s.St.MaxSeq(ctx)
			if err != nil {
				return
			}
		}
	}
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !uuidRe.MatchString(id) {
		Problem(w, http.StatusNotFound, "not_found", "No such event.")
		return
	}
	e, err := s.St.GetEvent(r.Context(), id)
	if err != nil {
		Problem(w, http.StatusNotFound, "not_found", "No such event.")
		return
	}
	writeJSON(w, s.event(e, true))
}

func (s *Server) incident(ctx context.Context, in *store.Incident) contractapi.Incident {
	out := contractapi.Incident{Incident: in.Incident, Status: in.Status, Time: ts(in.Time), EventID: in.EventID, Sources: []string{}}
	if out.Status != "unblocked" {
		out.Status = "blocked"
	}
	out.ClientPseudonym, out.ClientNet = s.client(in.IP)
	out.IP = address(in.IP)
	out.Reason = contractapi.Sanitize(in.Reason, contractapi.MaxReason)
	for _, src := range in.Sources {
		if len(out.Sources) < 32 {
			out.Sources = append(out.Sources, trimTo(src, 64))
		}
	}
	if !in.UnblockedAt.IsZero() {
		u := ts(in.UnblockedAt)
		out.UnblockedAt = &u
	}
	out.Site = in.Site
	// ADR-0011: aggregated incidents (count of blocked requests, first and last).
	out.Count, out.FirstSeen, out.LastSeen = max(in.Count, 1), ts(in.Time), ts(in.Time)
	if !in.FirstSeen.IsZero() {
		out.FirstSeen = ts(in.FirstSeen)
	}
	if !in.LastSeen.IsZero() {
		out.LastSeen = ts(in.LastSeen)
	}
	if s.SitesAffected != nil {
		if sa := s.SitesAffected(ctx, in.IP, in.Site, in.Time); sa != nil {
			out.SitesAffected = &contractapi.SitesAffected{Sites: sa.Sites, Count: sa.Count, Total: sa.Total}
		}
	}
	if s.IncidentBlock != nil {
		if b := s.IncidentBlock(ctx, in); b != nil {
			b.AgentReason = contractapi.Sanitize(b.AgentReason, contractapi.MaxReason)
			out.Block = b
		}
	}
	return out
}

func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request) {
	from, to, ok := window(w, r, contractapi.IncidentWindow)
	if !ok {
		return
	}
	limit, ok := limitOf(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	st := q.Get("status")
	if st != "" && st != "blocked" && st != "unblocked" {
		invalid(w, "status", "blocked or unblocked")
		return
	}
	site, ok := s.siteParam(w, r)
	if !ok {
		return
	}
	bms, bid, err := parseCursor(q.Get("cursor"))
	if err != nil {
		invalid(w, "cursor", "bad cursor")
		return
	}
	page := contractapi.IncidentPage{Items: []contractapi.Incident{}}
	scanned, more := 0, false
	for {
		chunk := min(500, contractapi.MaxScanRows-scanned)
		rows, err := s.St.IncidentsInRange(r.Context(), from, to, store.IncidentFilter{Site: site}, bms, bid, chunk)
		if err != nil {
			Problem(w, http.StatusInternalServerError, "internal", "")
			return
		}
		full := false
		for _, in := range rows {
			scanned++
			bms, bid = in.Time.UnixMilli(), in.Incident
			if st == "" || in.Status == st {
				page.Items = append(page.Items, s.incident(r.Context(), in))
				if full = len(page.Items) == limit; full {
					break
				}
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
		c := fmt.Sprintf("%d_%s", bms, bid)
		page.NextCursor = &c
	}
	if c, ok := r.Context().Value(ctxKey{}).(*callInfo); ok {
		c.rows = scanned
	}
	writeJSON(w, page)
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("incident")
	if !incidentRe.MatchString(id) {
		Problem(w, http.StatusNotFound, "not_found", "No such incident.")
		return
	}
	in, err := s.St.GetIncident(r.Context(), id)
	if err != nil {
		Problem(w, http.StatusNotFound, "not_found", "No such incident.")
		return
	}
	writeJSON(w, s.incident(r.Context(), in))
}

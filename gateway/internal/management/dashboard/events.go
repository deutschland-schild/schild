package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/decide"
	"github.com/deutschland-schild/schild/gateway/internal/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// ---------------------------------------------------------------- query helpers

type query struct {
	r    *http.Request
	errs []FieldError
}

func (q *query) str(name string, max int, re *regexp.Regexp) string {
	v := q.r.URL.Query().Get(name)
	if v == "" {
		return ""
	}
	if len(v) > max || (re != nil && !re.MatchString(v)) {
		q.errs = append(q.errs, FieldError{Pointer: "#/query/" + name, Detail: "ungültiger Wert"})
		return ""
	}
	return v
}

func (q *query) enum(name string, allowed ...string) string {
	v := q.r.URL.Query().Get(name)
	if v == "" {
		return ""
	}
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	q.errs = append(q.errs, FieldError{Pointer: "#/query/" + name, Detail: "erlaubt: " + strings.Join(allowed, ", ")})
	return ""
}

var tsRe = regexp.MustCompile(`^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

func (q *query) time(name string) time.Time {
	v := q.r.URL.Query().Get(name)
	if v == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil || !tsRe.MatchString(v) {
		q.errs = append(q.errs, FieldError{Pointer: "#/query/" + name, Detail: "Zeit im Format 2026-10-26T12:00:00Z"})
	}
	return t
}

func (q *query) limit() int {
	v := q.r.URL.Query().Get("limit")
	if v == "" {
		return 50
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 500 {
		q.errs = append(q.errs, FieldError{Pointer: "#/query/limit", Detail: "1 bis 500"})
		return 50
	}
	return n
}

func (q *query) cursor() int64 {
	v := q.r.URL.Query().Get("cursor")
	if len(v) > 256 {
		q.errs = append(q.errs, FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		return 0
	}
	n, err := store.ParseCursor(v)
	if err != nil {
		q.errs = append(q.errs, FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
	}
	return n
}

func (q *query) failed(w http.ResponseWriter) bool {
	if len(q.errs) == 0 {
		return false
	}
	invalid(w, "Einige Filter sind ungültig.", q.errs...)
	return true
}

func nextCursor(n int64) *string {
	if n == 0 {
		return nil
	}
	c := store.FormatCursor(n)
	return &c
}

var (
	typeRe    = regexp.MustCompile(`^schild\.[a-z]+\.[a-z_]+\.v1$`)
	countryRe = regexp.MustCompile(`^[A-Z]{2}$`)
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	incRe     = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)
)

var outcomes = []string{decide.Passed, decide.Logged, decide.Blocked, decide.WouldBlock}

func (q *query) eventFilter() store.EventFilter {
	f := store.EventFilter{
		Type: q.str("type", 64, typeRe), IP: q.str("ip", 64, nil), Country: q.str("country", 2, countryRe),
		Path: q.str("path", 512, nil), Rule: q.str("rule", 32, nil), Outcome: q.enum("outcome", outcomes...),
		Session: q.str("session", 40, nil), Q: q.str("q", 200, nil),
	}
	if v := q.r.URL.Query().Get("asn"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			q.errs = append(q.errs, FieldError{Pointer: "#/query/asn", Detail: "Zahl ab 0"})
		} else {
			a := uint32(n)
			f.ASN = &a
		}
	}
	if f.IP != "" {
		if strings.Contains(f.IP, "/") {
			if _, err := netip.ParsePrefix(f.IP); err != nil {
				q.errs = append(q.errs, FieldError{Pointer: "#/query/ip", Detail: "IP-Adresse oder Bereich"})
			}
		} else if _, err := netip.ParseAddr(f.IP); err != nil {
			q.errs = append(q.errs, FieldError{Pointer: "#/query/ip", Detail: "IP-Adresse oder Bereich"})
		}
	}
	return f
}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

// breakdownFilters reads the listEvents filters a breakdown row links to
// (D36 amendment 2026-10-29): net_class, method (OTHER = every method
// outside the method breakdown) and ua_class (the monitoring
// classification of the stored user agent, request events only).
func (q *query) breakdownFilters(f *store.EventFilter) {
	f.NetClass = q.enum("net_class", monitoring.NetClasses()...)
	if m := q.str("method", 16, methodRe); m == "OTHER" {
		f.OtherMethods = monitoring.Methods()
	} else {
		f.Method = m
	}
	if c := q.enum("ua_class", cm.UAClasses...); c != "" {
		f.Match = func(e *store.EventRow) bool { return e.Method != "" && monitoring.UAClass(e.UA) == c }
	}
}

// ---------------------------------------------------------------- events

type eventBody struct {
	Data struct {
		Client struct {
			Geo events.Geo `json:"geo"`
		} `json:"client"`
		WouldBlockReason string `json:"would_block_reason"`
	} `json:"data"`
}

func summarize(e *store.EventRow) EventSummary {
	s := EventSummary{ID: e.ID, Time: e.Time.UTC().Format("2006-01-02T15:04:05.000Z"), Type: e.Type, Summary: e.Summary, Site: e.Site}
	if e.Type == events.RequestEvaluated || e.Type == events.RequestBlocked {
		s.Outcome, s.IP, s.Method, s.Host, s.Path, s.Incident, s.SessionID = e.Outcome, e.IP, e.Method, e.Host, e.Path, e.Incident, e.Session
		st, sc := e.Status, e.Score
		s.Status, s.Score = &st, &sc
		s.Rules = append([]string{}, e.Rules...)
		var b eventBody
		if json.Unmarshal(e.Body, &b) == nil {
			if g := b.Data.Client.Geo; g.Country != "" {
				s.Geo = &Geo{Country: g.Country, City: g.City, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
			}
			if e.Outcome == decide.WouldBlock {
				s.WouldBlockReason = validReason(b.Data.WouldBlockReason)
			}
		}
	} else if e.Type == events.BlockSet || e.Type == events.BehaviourTriggered || e.Type == events.RateLimitExceeded {
		// Events about one address (a block set by hand or by an agent, a
		// scenario hit, a limit exceeded): the row names the address, where it
		// comes from and the incident, like a request row. Before, such a row
		// read "Hinweis, Ereignis" with every other column empty.
		s.IP, s.Incident, s.Host, s.Path = e.IP, e.Incident, e.Host, e.Path
		switch e.Outcome {
		case decide.Blocked, decide.WouldBlock:
			s.Outcome = e.Outcome
		case "block": // the action of a scenario or limit that blocked
			s.Outcome = decide.Blocked
		}
		var b eventBody
		if json.Unmarshal(e.Body, &b) == nil {
			if g := b.Data.Client.Geo; g.Country != "" {
				s.Geo = &Geo{Country: g.Country, City: g.City, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
			}
		}
	} else if len(e.Rules) > 0 {
		s.Rules = append([]string{}, e.Rules...)
	}
	return s
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	f := q.eventFilter()
	f.Site = s.siteParam(q)
	f.From, f.To = q.time("from"), q.time("to")
	q.breakdownFilters(&f)
	limit, cursor := q.limit(), q.cursor()
	if q.failed(w) {
		return
	}
	rows, next, err := s.St.ListEvents(r.Context(), f, cursor, limit)
	if err != nil {
		s.internal(w, err)
		return
	}
	page := EventPage{Items: []EventSummary{}, NextCursor: nextCursor(next)}
	for _, e := range rows {
		page.Items = append(page.Items, summarize(e))
	}
	writeJSON(w, 200, page)
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !uuidRe.MatchString(id) {
		problem(w, 404, "not_found", "Dieses Ereignis gibt es nicht (mehr).", nil)
		return
	}
	e, err := s.St.GetEvent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		problem(w, 404, "not_found", "Dieses Ereignis gibt es nicht (mehr). Ereignisse werden nach der eingestellten Frist gelöscht.", nil)
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	d := EventDetail{Event: json.RawMessage(e.Body)}
	if rel, err := s.St.Related(r.Context(), e, 10*time.Minute, 20); err == nil {
		for _, x := range rel {
			d.Related = append(d.Related, summarize(x))
		}
	}
	writeJSON(w, 200, d)
}

func (s *Server) caller(r *http.Request) (netip.Addr, string) {
	var res clientip.Result
	if s.Gate != nil {
		res = s.Gate.Settings().Resolver.Resolve(r)
	} else {
		res.IP, _ = clientip.Peer(r.RemoteAddr)
		res.Attribution = clientip.TCPPeer
	}
	attr := res.Attribution
	if res.IP.IsLoopback() {
		attr = "localhost"
	}
	return res.IP, attr
}

func (s *Server) getMine(w http.ResponseWriter, r *http.Request) {
	ip, attr := s.caller(r)
	lvl, _ := s.Allow.Match(ip, s.now())
	writeJSON(w, 200, MyIP{IP: ip.String(), Attribution: attr, Allowlisted: lvl != ""})
}

func (s *Server) allowMine(w http.ResponseWriter, r *http.Request) {
	var in AllowMineRequest
	if !decode(w, r, &in) {
		return
	}
	if in.TTL == "" {
		in.TTL = "7d"
	}
	ip, _ := s.caller(r)
	e, errs := allowlist.Validate(allowlist.Input{IP: ip.String(), Label: in.Label, Level: allowlist.NoBlock, TTL: in.TTL}, s.now())
	if len(errs) > 0 {
		delete(errs, "ip")
		invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	e.Source = "dashboard"
	if err := s.addAllowEntry(r, "allowMyIP", e); err != nil {
		s.internal(w, err)
		return
	}
	s.reloadAllow(r.Context())
	writeJSON(w, http.StatusCreated, s.allowView(&allowlist.Entry{AllowEntry: *e}, s.now()))
}

// ---------------------------------------------------------------- privacy

func parseIP(w http.ResponseWriter, v, pointer string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || len(v) > 64 {
		invalid(w, "Das ist keine gültige IP-Adresse.", FieldError{Pointer: pointer, Detail: "IPv4- oder IPv6-Adresse"})
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func (s *Server) privacySearch(w http.ResponseWriter, r *http.Request) {
	ip, ok := parseIP(w, r.URL.Query().Get("ip"), "#/query/ip")
	if !ok {
		return
	}
	sum, err := s.St.SummarizeIP(r.Context(), ip.String())
	if err != nil {
		s.internal(w, err)
		return
	}
	lvl, _ := s.Allow.Match(ip, s.now())
	out := PrivacySummary{IP: ip.String(), Events: sum.Events, Sessions: sum.Sessions, Incidents: sum.Incidents,
		FirstSeen: tsp(sum.FirstSeen), LastSeen: tsp(sum.LastSeen), Allowlisted: lvl != ""}
	if !sum.Untruncated.IsZero() {
		days := s.Config().Retention.RawIPDays
		out.IPTruncatedAfter = tsp(sum.Untruncated.Add(time.Duration(days) * 24 * time.Hour))
	}
	writeJSON(w, 200, out)
}

func (s *Server) privacyExport(w http.ResponseWriter, r *http.Request) {
	var req PrivacyRequest
	if !decode(w, r, &req) {
		return
	}
	ip, ok := parseIP(w, req.IP, "/ip")
	if !ok {
		return
	}
	rows, err := s.St.EventsByIP(r.Context(), ip.String(), 100000)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := PrivacyExport{IP: ip.String(), ExportedAt: ts(s.now()), Events: []json.RawMessage{}}
	for _, e := range rows {
		out.Events = append(out.Events, json.RawMessage(e.Body))
	}
	if s.Requests != nil {
		if out.Requests, err = s.Requests.ByIP(r.Context(), ip, 10000, s.now()); err != nil {
			s.internal(w, err)
			return
		}
	}
	// The audit entries that name the address belong to what is stored
	// about it (contracts/audit.md section 7).
	if out.Audit, err = s.Audit.Naming(r.Context(), ip.String(), auditlog.MaxPage+1); err != nil {
		s.internal(w, err)
		return
	}
	if len(out.Audit) > auditlog.MaxPage {
		out.Audit, out.AuditTruncated = out.Audit[:auditlog.MaxPage], true
	}
	// That it happened and how much, not the content and not the address.
	en := s.entry(r, "privacy.export", "privacyExport")
	en.After = map[string]any{"events": len(out.Events), "requests": len(out.Requests)}
	if err := s.Audit.Write(r.Context(), en); err != nil {
		s.internal(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="schild-export-`+strings.NewReplacer(":", "-", ".", "-").Replace(ip.String())+`.json"`)
	writeJSON(w, 200, out)
}

// TruncateBody replaces the client address in a stored CloudEvent.
func TruncateBody(body []byte, short string) []byte {
	var ev map[string]any
	if json.Unmarshal(body, &ev) != nil {
		return body
	}
	data, _ := ev["data"].(map[string]any)
	if data == nil {
		return body
	}
	if c, ok := data["client"].(map[string]any); ok {
		c["ip"] = short
		delete(c, "port")
	}
	delete(data, "session_id")
	b, err := json.Marshal(ev)
	if err != nil {
		return body
	}
	return b
}

func (s *Server) privacyDelete(w http.ResponseWriter, r *http.Request) {
	var req PrivacyDeleteRequest
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		invalid(w, "Bestätige das Löschen.", FieldError{Pointer: "/confirm", Detail: "muss true sein"})
		return
	}
	ip, ok := parseIP(w, req.IP, "/ip")
	if !ok {
		return
	}
	// Art. 17 also lifts a running block, kept ones included (D29
	// amendment). The blocks a group holds of this client end with the
	// erasure: their lifts are noted in the transaction that erases, and no
	// block of the group starts between that and the end of the block here.
	//
	// The request ring is erased first: it is a store of its own, and the
	// entry of the erasure, written with the erasure of schild.db, names
	// how much went there too. The entry holds numbers and no address
	// (privacy.erase); the audit entries that name the address stay as
	// they are until audit.keep_days (contracts/audit.md section 7).
	var err error
	erased := 0
	if s.Requests != nil {
		if erased, err = s.Requests.ForgetIP(r.Context(), ip); err != nil {
			s.internal(w, err)
			return
		}
	}
	incidents := 0
	if sum, err := s.St.SummarizeIP(r.Context(), ip.String()); err == nil {
		incidents = len(sum.Incidents)
	}
	// A single gateway names no lifts, and still ends the block that runs.
	running := 0
	if s.Behaviour != nil {
		if _, ok := s.Behaviour.ActiveBlock(ip); ok {
			running = 1
		}
	}
	var res *store.DeleteResult
	erase := func(lifts []string) error {
		err := s.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) (err error) {
			if res, err = s.St.DeleteIP(ctx, ip.String(), req.KeepIncidents, TruncateBody, lifts...); err != nil {
				return err
			}
			en := s.entry(r, "privacy.erase", "privacyDelete")
			en.After = map[string]any{"events": res.Events, "incidents": incidents, "requests": erased, "blocks": max(len(lifts), running),
				"allowlist": res.Allowlist, "keep_incidents": req.KeepIncidents}
			rec.Add(en)
			return nil
		})
		if err == nil && s.Behaviour != nil {
			s.Behaviour.Forget(ip)
		}
		return err
	}
	if s.ClientBlocks != nil {
		err = s.ClientBlocks(ip, erase)
	} else {
		err = erase(nil)
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	if xs, err := s.St.ActiveExceptions(r.Context(), s.now()); err == nil && s.Gate != nil {
		s.Gate.Exceptions.Load(xs)
	}
	s.reloadAllow(r.Context())
	out := PrivacyDeleteResult{IP: ip.String(), DeletedEvents: res.Events, DeletedSessions: res.Sessions, DeletedAllowlistEntries: res.Allowlist, ErasedRequests: erased}
	if s.Erased != nil {
		out.Nodes = s.Erased(r.Context(), ip, req.KeepIncidents).bounded()
	}
	writeJSON(w, 200, out)
}

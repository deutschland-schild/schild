package dashboard

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// unblockPlan is the resolved state of one release of an incident: the
// client it is for, what goes into the transaction and what the answer needs.
type unblockPlan struct {
	in        *store.Incident
	req       UnblockRequest
	now       time.Time
	live      bool
	lift      bool
	website   string
	client    string
	shortened bool
	ip        netip.Addr
	exception *store.Exception
	allow     *store.AllowEntry
	allowID   string
}

func (s *Server) unblock(w http.ResponseWriter, r *http.Request) {
	req, ok := s.unblockRequest(w, r)
	if !ok {
		return
	}
	in, live, ok := s.unblockableIncident(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	plan := s.newUnblockPlan(in, req, live, s.now())
	if err := s.runUnblock(ctx, r, &plan); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			problem(w, 409, "conflict", "Dieser Vorfall ist schon freigeschaltet.", nil)
			return
		}
		s.internal(w, err)
		return
	}
	s.finishUnblock(ctx, &plan)
	in, _ = s.St.GetIncident(ctx, plan.in.Incident)
	writeJSON(w, 200, s.incidentView(ctx, in))
}

// unblockRequest decodes and validates the request of a release.
func (s *Server) unblockRequest(w http.ResponseWriter, r *http.Request) (UnblockRequest, bool) {
	var req UnblockRequest
	if !decode(w, r, &req) {
		return req, false
	}
	if req.AllowTTL == "" {
		req.AllowTTL = "7d"
	}
	if len(req.Note) > 500 {
		invalid(w, "Die Notiz ist zu lang.", FieldError{Pointer: "/note", Detail: "höchstens 500 Zeichen"})
		return req, false
	}
	if _, err := allowlist.Expiry(req.AllowTTL, s.now()); err != nil {
		invalid(w, "Ungültige Dauer.", FieldError{Pointer: "/allow_ttl", Detail: "24h, 7d, 30d oder never"})
		return req, false
	}
	return req, true
}

// unblockableIncident loads the incident and reports whether it can be
// released: a block that runs, here or on the nodes of the group that hold
// its record, can be released whatever the status of its incident says (an
// allowlist entry ends a block and marks its incident unblocked without a
// lift, and the block runs again when the entry is gone).
func (s *Server) unblockableIncident(w http.ResponseWriter, r *http.Request) (*store.Incident, bool, bool) {
	in := s.loadIncident(w, r)
	if in == nil {
		return nil, false, false
	}
	live := (s.Behaviour != nil && s.Behaviour.IncidentRunning(in.Incident)) || (s.BlockHeld != nil && s.BlockHeld(in.Incident))
	if in.Status != "blocked" && !live {
		problem(w, 409, "conflict", "Dieser Vorfall ist schon freigeschaltet.", nil)
		return nil, false, false
	}
	return in, live, true
}

// newUnblockPlan resolves the client, exception, allowlist entry and audit
// context of the release before anything is written.
func (s *Server) newUnblockPlan(in *store.Incident, req UnblockRequest, live bool, now time.Time) unblockPlan {
	ip, ipErr, shortened := s.resolveUnblockClient(in, now)
	p := unblockPlan{
		in: in, req: req, now: now, live: live,
		lift:    live || slices.ContainsFunc(in.Sources, behaviour.IsBlockSource),
		website: auditWebsite(in.Site),
		ip:      ip, shortened: shortened,
	}
	if ipErr == nil {
		p.client = ip.String()
	}
	srcs := unblockSources(in)
	p.exception = unblockException(in, srcs, ip, ipErr, now)
	p.allow = s.unblockAllowEntry(in, req, ip, ipErr, shortened, now)
	if p.allow != nil {
		p.allowID = p.allow.ID
	}
	return p
}

// resolveUnblockClient returns the client of the exception and the allowlist
// entry: the address stored with the incident, as long as it is the whole
// one. Retention shortens it, and the shortened address is somebody else's;
// then the client is the one of the incident's block, and when no block of it
// is known, nobody: neither exception nor entry is made.
func (s *Server) resolveUnblockClient(in *store.Incident, now time.Time) (netip.Addr, error, bool) {
	ip, ipErr := netip.ParseAddr(in.IP)
	shortened := ipErr == nil && s.shortened(in, ip, now)
	if shortened {
		ipErr = errShortened
		if client, ok := s.blockClient(in.Incident); ok {
			ip, ipErr = client, nil
		}
	}
	return ip, ipErr, shortened
}

// unblockSources are the sources that blocked the incident, without the
// limits: an exception is for the rules, not for a rate limit.
func unblockSources(in *store.Incident) []string {
	var srcs []string
	for _, src := range in.Sources {
		if !strings.HasPrefix(src, "limit") {
			srcs = append(srcs, src)
		}
	}
	return srcs
}

// unblockException is the exception for this client: it passes the sources
// that blocked it, for 24 h.
func unblockException(in *store.Incident, srcs []string, ip netip.Addr, ipErr error, now time.Time) *store.Exception {
	if ipErr != nil || len(srcs) == 0 {
		return nil
	}
	return &store.Exception{IP: ip.String(), Sources: srcs, Expires: now.Add(24 * time.Hour), Incident: in.Incident}
}

// unblockAllowEntry is the allowlist entry the release makes when asked for.
// The client of a block is known by its key, which for IPv6 is the /64: an
// allowlist entry of one address would not be the client's. Then none is
// made, and the answer names none; the exception above is by client and
// holds.
func (s *Server) unblockAllowEntry(in *store.Incident, req UnblockRequest, ip netip.Addr, ipErr error, shortened bool, now time.Time) *store.AllowEntry {
	if !req.AllowIP || ipErr != nil || (shortened && !ip.Is4()) {
		return nil
	}
	e, errs := allowlist.Validate(allowlist.Input{IP: ip.String(), Label: "Vorfall " + in.Incident, Level: allowlist.NoBlock, TTL: req.AllowTTL}, now)
	if len(errs) != 0 {
		return nil
	}
	e.Source = "dashboard"
	e.ID = store.NewID("al_")
	return e
}

// runUnblock writes the release and ends every other block of the client the
// node holds. The exception, the allowlist entry, the unblock and the lifts
// for the group are one transaction with their audit entries (contracts/audit.md
// section 2): one block.lift per incident, client.release for the exception,
// allowlist.add for the entry. On a node of a group the lift for the group is
// noted with the decision (store/outbox.go); a single gateway notes none.
//
// A person who releases means the client, and two nodes often block one
// client at the same moment under two incidents: every block the node holds
// for the client is lifted with this one (contracts/cluster.md, lifts), noted
// in the same transaction and ended here in the same step, with no block
// record arriving in between. It is no release of the address: counters,
// ladder and release time stay.
//
// D87: the timed block ends now, not only for the requests of this client
// (the exception): it leaves the list of blocks and, within a second, the
// host's firewall.
//
// A lift is for an incident that has a block (a block of a scenario, of an
// agent or set by hand). The incident of a single refused request is
// unblocked as on a single gateway, without a lift.
func (s *Server) runUnblock(ctx context.Context, r *http.Request, p *unblockPlan) error {
	// Without a lift (the incident of a single refused request) the blocks
	// of the client are not asked: it is no release of the client's blocks.
	if p.lift && s.IncidentBlocks != nil && s.Behaviour != nil {
		stored := p.in.IP
		if p.shortened {
			stored = ""
		}
		return s.IncidentBlocks(p.in.Incident, stored, func(held []string) error {
			return s.runUnblockTx(ctx, r, p, held)
		})
	}
	return s.runUnblockTx(ctx, r, p, nil)
}

func (s *Server) runUnblockTx(ctx context.Context, r *http.Request, p *unblockPlan, held []string) error {
	if !p.lift {
		held = nil
	}
	err := s.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		if err := s.unblockExceptionTx(ctx, r, p, rec); err != nil {
			return err
		}
		if err := s.unblockAllowTx(ctx, r, p, rec); err != nil {
			return err
		}
		if err := s.St.MarkUnblockedLift(ctx, store.Unblock{Incident: p.in.Incident, At: p.now, AllowEntry: p.allowID, Live: p.live, Lift: p.lift, Others: held}); err != nil {
			return err
		}
		s.recordBlockLifts(r, p, held, rec)
		return nil
	})
	if err != nil {
		return err
	}
	for _, incident := range held {
		if incident != p.in.Incident {
			s.Behaviour.LiftIncident(incident)
		}
	}
	return nil
}

func (s *Server) unblockExceptionTx(ctx context.Context, r *http.Request, p *unblockPlan, rec *auditlog.Rec) error {
	if p.exception == nil {
		return nil
	}
	if err := s.St.AddException(ctx, *p.exception); err != nil {
		return err
	}
	e := s.entry(r, "client.release", "unblockIncident")
	e.Website, e.Incident, e.Reason = p.website, p.in.Incident, p.req.Note
	e.After = map[string]any{"client": p.exception.IP, "until": ts(p.exception.Expires)}
	rec.Add(e)
	return nil
}

func (s *Server) unblockAllowTx(ctx context.Context, r *http.Request, p *unblockPlan, rec *auditlog.Rec) error {
	if p.allow == nil {
		return nil
	}
	if err := s.St.AddAllow(ctx, p.allow); err != nil {
		return err
	}
	e := s.entry(r, "allowlist.add", "unblockIncident")
	e.Subject, e.Incident, e.After = p.allow.ID, p.in.Incident, allowState(p.allow)
	rec.Add(e)
	return nil
}

// recordBlockLifts writes one block.lift per incident: the clicked one and
// every other block the node holds for the client.
func (s *Server) recordBlockLifts(r *http.Request, p *unblockPlan, held []string, rec *auditlog.Rec) {
	lifted := []string{p.in.Incident}
	for _, incident := range held {
		if incident != p.in.Incident {
			lifted = append(lifted, incident)
		}
	}
	for _, incident := range lifted {
		e := s.entry(r, "block.lift", "unblockIncident")
		e.Subject, e.Website, e.Incident, e.Reason = incident, p.website, incident, p.req.Note
		if p.client != "" {
			e.Before = map[string]any{"client": p.client}
		}
		if p.req.FalsePositive {
			e.After = map[string]any{"false_positive": true}
		}
		rec.Add(e)
	}
}

// finishUnblock applies what the committed change means in memory.
func (s *Server) finishUnblock(ctx context.Context, p *unblockPlan) {
	if p.exception != nil && s.Gate != nil {
		s.Gate.Exceptions.Add(p.ip, p.exception.Sources, p.exception.Expires)
	}
	if p.allow != nil {
		s.reloadAllow(ctx)
	}
	// The block of the clicked incident; in a group the next block of the
	// client would start with it, and there is none left.
	switch {
	case s.LiftIncident != nil:
		s.LiftIncident(p.in.Incident)
	case s.Behaviour != nil:
		s.Behaviour.LiftIncident(p.in.Incident)
	}
	if s.Events != nil {
		data := events.Unblocked{Incident: p.in.Incident, RequestID: p.in.EventID, By: "operator", FalsePositive: p.req.FalsePositive, AllowlistEntry: p.allowID}
		s.Events.Emit(events.RequestUnblocked, p.now, data, eventlog.Index{IP: p.in.IP, Incident: p.in.Incident, Summary: "incident unblocked " + p.in.Incident})
	}
}

// errShortened: the address of an incident was shortened by retention.
var errShortened = errors.New("the address of the incident is shortened")

// shortened reports whether the address stored with an incident is the
// shortened one: retention ran over it. Retention shortens the incidents
// older than retention.raw_ip_days (store.ApplyRetention); a younger one
// holds the whole address, also when that ends in .0 or is the first of
// its /48. An old one that still reads as a whole address was not
// shortened yet.
func (s *Server) shortened(in *store.Incident, ip netip.Addr, now time.Time) bool {
	days := s.Config().Retention.RawIPDays
	return in.Time.Before(now.Add(-time.Duration(days)*24*time.Hour)) && clientip.Truncate(ip) == ip.Unmap()
}

// blockClient is the client of the block of an incident, as the engine runs
// it or, on a node of a group, as the group holds it.
func (s *Server) blockClient(incident string) (netip.Addr, bool) {
	if s.Behaviour != nil {
		if key, ok := s.Behaviour.IncidentKey(incident); ok {
			return key.Addr(), true
		}
	}
	if s.BlockClient != nil {
		return s.BlockClient(incident)
	}
	return netip.Addr{}, false
}

// ---------------------------------------------------------------- allowlist

func (s *Server) reloadAllow(ctx context.Context) {
	if s.ReloadAllow != nil {
		if err := s.ReloadAllow(ctx); err != nil && s.Log != nil {
			s.Log.Error("reload allowlist", "err", err)
		}
	}
}

func (s *Server) allowView(e *allowlist.Entry, now time.Time) AllowlistEntry {
	v := AllowlistEntry{ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label, Level: e.Level, Expires: e.Expires,
		Expired: e.Expired(now), CreatedAt: ts(e.CreatedAt), Source: e.Source}
	if v.Expires == "" {
		v.Expires = "never"
	}
	for _, a := range e.Resolved {
		v.Resolved = append(v.Resolved, a.String())
	}
	return v
}

func (s *Server) listAllow(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	limit := q.limit()
	off := 0
	if c := r.URL.Query().Get("cursor"); c != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(c, "o"))
		if err != nil || n < 0 || !strings.HasPrefix(c, "o") {
			q.errs = append(q.errs, FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		}
		off = n
	}
	if q.failed(w) {
		return
	}
	now := s.now()
	all := s.Allow.Entries()
	page := AllowlistPage{Items: []AllowlistEntry{}}
	if off < len(all) {
		end := min(off+limit, len(all))
		for _, e := range all[off:end] {
			page.Items = append(page.Items, s.allowView(e, now))
		}
		if end < len(all) {
			c := "o" + strconv.Itoa(end)
			page.NextCursor = &c
		}
	}
	writeJSON(w, 200, page)
}

func fieldErrors(m map[string]string) []FieldError {
	var out []FieldError
	for k, v := range m {
		out = append(out, FieldError{Pointer: "/" + k, Detail: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pointer < out[j].Pointer })
	return out
}

func (s *Server) addAllow(w http.ResponseWriter, r *http.Request) {
	var in AllowlistInput
	if !decode(w, r, &in) {
		return
	}
	e, errs := allowlist.Validate(allowlist.Input{IP: in.IP, CIDR: in.CIDR, Host: in.Host, Label: in.Label, Level: in.Level, TTL: in.TTL}, s.now())
	if in.Level == allowlist.BypassWAF && !in.ConfirmBypass {
		if errs == nil {
			errs = map[string]string{}
		}
		errs["confirm_bypass"] = "Bestätige, dass die Prüfung für diesen Absender ganz entfällt."
	}
	if len(errs) > 0 {
		invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	e.Source = "dashboard"
	if err := s.addAllowEntry(r, "addAllowlistEntry", e); err != nil {
		s.internal(w, err)
		return
	}
	s.reloadAllow(r.Context())
	writeJSON(w, http.StatusCreated, s.allowView(&allowlist.Entry{AllowEntry: *e}, s.now()))
}

// addAllowEntry stores an own IP and its audit entry in one transaction.
func (s *Server) addAllowEntry(r *http.Request, operation string, e *store.AllowEntry) error {
	return s.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		if err := s.St.AddAllow(ctx, e); err != nil {
			return err
		}
		en := s.entry(r, "allowlist.add", operation)
		en.Subject, en.After = e.ID, allowState(e)
		rec.Add(en)
		return nil
	})
}

func (s *Server) deleteAllow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if strings.HasPrefix(id, "cfg-") {
		problem(w, 409, "conflict", "Dieser Eintrag steht in schild.yaml. Ändere ihn dort.", nil)
		return
	}
	err := s.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		old, err := s.St.GetAllow(ctx, id)
		if err != nil {
			return err
		}
		if err := s.St.DeleteAllow(ctx, id); err != nil {
			return err
		}
		en := s.entry(r, "allowlist.remove", "deleteAllowlistEntry")
		en.Subject, en.Before = id, allowState(old)
		rec.Add(en)
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			problem(w, 404, "not_found", "Diesen Eintrag gibt es nicht.", nil)
			return
		}
		s.internal(w, err)
		return
	}
	s.reloadAllow(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

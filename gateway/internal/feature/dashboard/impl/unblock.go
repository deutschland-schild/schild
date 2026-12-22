package impl

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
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
	if !slices.Contains([]string{"24h", "7d", "30d", "never"}, req.AllowTTL) {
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
		lift:    live || slices.ContainsFunc(in.Sources, isBlockSource),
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
	list := s.allowlist()
	if list == nil {
		return nil
	}
	e, ok := list.NewEntry(ip, "Vorfall "+in.Incident, req.AllowTTL, now)
	if !ok {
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
// FEAT-10: the timed block ends now, not only for the requests of this client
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
	e.Subject, e.Incident, e.After = p.allow.ID, p.in.Incident, p.allow.AuditState()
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

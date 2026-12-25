package impl

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// unblockRequest unblocks an incident.
type unblockRequest struct {
	FalsePositive bool      `json:"false_positive"`
	AllowIP       bool      `json:"allow_ip"`
	AllowTTL      string    `json:"allow_ttl"`
	allowTTL      allow.TTL // AllowTTL, checked
	Note          string    `json:"note"`
}

// unblockPlan is the resolved state of one release of an incident: the
// client it is for, what goes into the transaction and what the answer needs.
type unblockPlan struct {
	in        *stored_events.Incident
	req       unblockRequest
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

func (s *DashboardService) unblock(w http.ResponseWriter, r *http.Request) {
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
	in, _ = stored_events.GetIncident(ctx, s.store, plan.in.Incident)
	writeJSON(w, 200, s.incidentView(ctx, in))
}

// unblockRequest decodes and validates the request of a release.
func (s *DashboardService) unblockRequest(w http.ResponseWriter, r *http.Request) (unblockRequest, bool) {
	var req unblockRequest
	if !decode(w, r, &req) {
		return req, false
	}
	if len(req.Note) > 500 {
		invalid(w, "Die Notiz ist zu lang.", dashboard.FieldError{Pointer: "/note", Detail: "höchstens 500 Zeichen"})
		return req, false
	}
	var err error
	if req.allowTTL, err = allow.ParseTTL(cmp.Or(req.AllowTTL, "7d")); err != nil {
		invalid(w, "Ungültige Dauer.", dashboard.FieldError{Pointer: "/allow_ttl", Detail: "24h, 7d, 30d oder never"})
		return req, false
	}
	return req, true
}

// unblockableIncident loads the incident and reports whether it can be
// released: a block that runs, here or on the nodes of the group that hold
// its record, can be released whatever the status of its incident says (an
// allowlist entry ends a block and marks its incident unblocked without a
// lift, and the block runs again when the entry is gone).
func (s *DashboardService) unblockableIncident(w http.ResponseWriter, r *http.Request) (*stored_events.Incident, bool, bool) {
	in := s.loadIncident(w, r)
	if in == nil {
		return nil, false, false
	}
	live := false
	if b := s.blocks; b != nil {
		_, live = b.OfIncident(in.Incident)
	}
	if in.Status != "blocked" && !live {
		problem(w, 409, "conflict", "Dieser Vorfall ist schon freigeschaltet.", nil)
		return nil, false, false
	}
	return in, live, true
}

// newUnblockPlan resolves the client, exception, allowlist entry and audit
// context of the release before anything is written.
func (s *DashboardService) newUnblockPlan(in *stored_events.Incident, req unblockRequest, live bool, now time.Time) unblockPlan {
	ip, ipErr, shortened := s.resolveUnblockClient(in, now)
	p := unblockPlan{
		in: in, req: req, now: now, live: live,
		lift:    live || slices.ContainsFunc(in.Sources, decisions.Source.SetsBlocks),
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
func (s *DashboardService) resolveUnblockClient(in *stored_events.Incident, now time.Time) (netip.Addr, error, bool) {
	ip, ipErr := netip.ParseAddr(in.IP)
	shortened := ipErr == nil && s.shortened(in, ip, now)
	if shortened {
		ipErr = errShortened
		if b := s.blocks; b != nil {
			if client, _ := b.OfIncident(in.Incident); client.IsValid() {
				ip, ipErr = client, nil
			}
		}
	}
	return ip, ipErr, shortened
}

// unblockSources are the sources that blocked the incident, without the
// limits: an exception is for the rules, not for a rate limit.
func unblockSources(in *stored_events.Incident) []decisions.Source {
	var srcs []decisions.Source
	for _, src := range in.Sources {
		if !src.IsLimit() {
			srcs = append(srcs, src)
		}
	}
	return srcs
}

// unblockException is the exception for this client: it passes the sources
// that blocked it, for 24 h.
func unblockException(in *stored_events.Incident, srcs []decisions.Source, ip netip.Addr, ipErr error, now time.Time) *store.Exception {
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
func (s *DashboardService) unblockAllowEntry(in *stored_events.Incident, req unblockRequest, ip netip.Addr, ipErr error, shortened bool, now time.Time) *store.AllowEntry {
	if !req.AllowIP || ipErr != nil || (shortened && !ip.Is4()) {
		return nil
	}
	e, ok := s.allowlist.NewEntry(ip, "Vorfall "+in.Incident.String(), req.allowTTL, now)
	if !ok {
		return nil
	}
	e.Source = author.Dashboard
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
func (s *DashboardService) runUnblock(ctx context.Context, r *http.Request, p *unblockPlan) error {
	// Without a lift (the incident of a single refused request) the blocks
	// of the client are not asked: it is no release of the client's blocks.
	if b := s.blocks; p.lift && b != nil {
		stored := p.in.IP
		if p.shortened {
			stored = ""
		}
		return b.LiftWithOthers(p.in.Incident, stored, func(held []decisions.Incident) error {
			return s.runUnblockTx(ctx, r, p, held)
		})
	}
	return s.runUnblockTx(ctx, r, p, nil)
}

func (s *DashboardService) runUnblockTx(ctx context.Context, r *http.Request, p *unblockPlan, held []decisions.Incident) error {
	if !p.lift {
		held = nil
	}
	return s.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		if err := s.unblockExceptionTx(ctx, r, p, rec); err != nil {
			return err
		}
		if err := s.unblockAllowTx(ctx, r, p, rec); err != nil {
			return err
		}
		if err := stored_events.MarkUnblockedLift(ctx, s.store, stored_events.Unblock{Incident: p.in.Incident, At: p.now, AllowEntry: p.allowID, Live: p.live, Lift: p.lift, Others: held}); err != nil {
			return err
		}
		s.recordBlockLifts(r, p, held, rec)
		return nil
	})
}

func (s *DashboardService) unblockExceptionTx(ctx context.Context, r *http.Request, p *unblockPlan, rec *audit_log.Rec) error {
	if p.exception == nil {
		return nil
	}
	if err := s.store.AddException(ctx, *p.exception); err != nil {
		return err
	}
	e := s.newAuditEntry(r, "client.release", "unblockIncident")
	e.Website, e.Incident, e.Reason = p.website, p.in.Incident, p.req.Note
	e.After = map[string]any{"client": p.exception.IP, "until": timeText(p.exception.Expires)}
	rec.Add(e)
	return nil
}

func (s *DashboardService) unblockAllowTx(ctx context.Context, r *http.Request, p *unblockPlan, rec *audit_log.Rec) error {
	if p.allow == nil {
		return nil
	}
	if err := s.store.AddAllow(ctx, p.allow); err != nil {
		return err
	}
	e := s.newAuditEntry(r, "allowlist.add", "unblockIncident")
	e.Subject, e.Incident, e.After = p.allow.ID, p.in.Incident, p.allow.AuditState()
	rec.Add(e)
	return nil
}

// recordBlockLifts writes one block.lift per incident: the clicked one and
// every other block the node holds for the client.
func (s *DashboardService) recordBlockLifts(r *http.Request, p *unblockPlan, held []decisions.Incident, rec *audit_log.Rec) {
	lifted := []decisions.Incident{p.in.Incident}
	for _, incident := range held {
		if incident != p.in.Incident {
			lifted = append(lifted, incident)
		}
	}
	for _, incident := range lifted {
		e := s.newAuditEntry(r, "block.lift", "unblockIncident")
		e.Subject, e.Website, e.Incident, e.Reason = incident.String(), p.website, incident, p.req.Note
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
func (s *DashboardService) finishUnblock(ctx context.Context, p *unblockPlan) {
	if p.exception != nil {
		s.releasedClients.Add(p.ip, p.exception.Sources, p.exception.Expires)
	}
	if p.allow != nil {
		s.reloadAllow(ctx)
	}
	// The block of the clicked incident; in a group the next block of the
	// client would start with it, and there is none left.
	if b := s.blocks; b != nil {
		_, _ = b.Lift(p.in.Incident, nil) // stored in runUnblockTx, and that alone can fail
	}
	if s.events != nil {
		data := events.Unblocked{Incident: p.in.Incident, RequestID: p.in.EventID, By: "operator", FalsePositive: p.req.FalsePositive, AllowlistEntry: p.allowID}
		s.events.Emit(events.RequestUnblocked, p.now, data, event_log.Index{IP: p.in.IP, Incident: p.in.Incident, Summary: "incident unblocked " + p.in.Incident.String()})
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
func (s *DashboardService) shortened(in *stored_events.Incident, ip netip.Addr, now time.Time) bool {
	days := s.storage.Retention().RawIPDays
	return in.Time.Before(now.Add(-time.Duration(days)*24*time.Hour)) && clientip.Truncate(ip) == ip.Unmap()
}

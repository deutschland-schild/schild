package impl

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// releaseRequest releases a client.
type releaseRequest struct {
	IP       string    `json:"ip"`
	Scenario string    `json:"scenario,omitempty"`
	LimitID  string    `json:"limit_id,omitempty"`
	Allow    string    `json:"allow,omitempty"`
	TTL      string    `json:"ttl,omitempty"`
	ttl      allow.TTL // TTL, checked
	Label    string    `json:"label,omitempty"`
}

// releaseResult is what a release did.
type releaseResult struct {
	IP               string             `json:"ip"`
	BlocksEnded      int                `json:"blocks_ended"`
	ExceptionUntil   *string            `json:"exception_until,omitempty"`
	ExceptionSources []decisions.Source `json:"exception_sources,omitempty"`
	AllowlistEntry   *string            `json:"allowlist_entry"`
}

// releasePlan is what a release sets next to the end of the blocks: an
// exception for a while, or an own IP for good. It is built before anything
// ends, and holds what the audit entries and the answer name.
type releasePlan struct {
	req       releaseRequest
	ip        netip.Addr
	now       time.Time
	exception *store.Exception
	allow     *store.AllowEntry
}

// releaseInput validates the request of a release; false answers the problem.
func (s *DashboardService) releaseInput(w http.ResponseWriter, req *releaseRequest) bool {
	if req.Allow == "" {
		req.Allow = "none"
	}
	var fe []dashboard.FieldError
	if req.Allow != "none" && req.Allow != "exception" && req.Allow != "permanent" {
		fe = append(fe, dashboard.FieldError{Pointer: "/allow", Detail: "none, exception oder permanent"})
	}
	var err error
	if req.ttl, err = allow.ParseTTL(cmp.Or(req.TTL, "7d")); err != nil || !req.ttl.IsLimited() {
		fe = append(fe, dashboard.FieldError{Pointer: "/ttl", Detail: "24h, 7d oder 30d"})
	}
	if req.Scenario != "" && (&config.BehaviourScenarios{}).Get(req.Scenario) == nil {
		fe = append(fe, dashboard.FieldError{Pointer: "/scenario", Detail: "unbekanntes Szenario"})
	}
	if req.LimitID != "" && s.findLimit(req.LimitID) == nil {
		fe = append(fe, dashboard.FieldError{Pointer: "/limit_id", Detail: "unbekanntes Limit"})
	}
	if len(req.Label) > 64 {
		fe = append(fe, dashboard.FieldError{Pointer: "/label", Detail: "höchstens 64 Zeichen"})
	}
	if len(fe) > 0 {
		invalid(w, "Diese Freigabe ist so nicht möglich.", fe...)
		return false
	}
	return true
}

// releasePlanOf builds what the release sets next to the end of the blocks:
// an exception for a while, or an own IP for good.
func (s *DashboardService) releasePlanOf(w http.ResponseWriter, req releaseRequest, ip netip.Addr, now time.Time) (*releasePlan, bool) {
	p := &releasePlan{req: req, ip: ip, now: now}
	switch req.Allow {
	case "exception":
		p.exception = req.exception(ip, now)
	case "permanent":
		entry, ok := s.allowlist.NewEntry(ip, releaseLabel(req.Label), allow.Unlimited, now)
		if !ok {
			invalid(w, "Diese Adresse lässt sich nicht dauerhaft erlauben.")
			return nil, false
		}
		entry.Source = author.Dashboard
		entry.ID = store.NewID("al_")
		p.allow = entry
	}
	return p, true
}

// exception is the exception of a release: for the scenario or the
// limit it names, for every behaviour source without one.
func (r releaseRequest) exception(ip netip.Addr, now time.Time) *store.Exception {
	srcs := []decisions.Source{decisions.AnyBehaviour, decisions.AnyRateLimit}
	switch {
	case r.Scenario != "":
		srcs = []decisions.Source{decisions.Behaviour(r.Scenario)}
	case r.LimitID != "":
		srcs = []decisions.Source{decisions.RateLimit(r.LimitID)}
	}
	return &store.Exception{IP: ip.String(), Sources: srcs, Expires: r.ttl.EndsAt(now)}
}

// releaseLabel is the label of the allowlist entry a release makes.
func releaseLabel(label string) string {
	if label == "" {
		return "Freigabe Verhalten"
	}
	return label
}

// releaseTx writes the release, what it sets and their audit entries as one
// change (contracts/audit.md section 2: one block.lift per incident,
// client.release, allowlist.add). lifted are the incidents of all blocks of the
// client, in a group also of those that do not run on this node. A single
// gateway notes no lift for a group, and still opens the transaction.
func (s *DashboardService) releaseTx(ctx context.Context, r *http.Request, p *releasePlan, lifted []decisions.Incident) error {
	return s.audit.Tx(ctx, func(txCtx context.Context, rec *audit_log.Rec) error {
		if err := stored_events.LiftIncidents(txCtx, s.store, p.now, lifted...); err != nil {
			return err
		}
		s.recordReleaseLifts(r, lifted, p.ip, rec)
		return s.recordRelease(txCtx, r, p, rec)
	})
}

// recordReleaseLifts writes one block.lift per incident, once each.
func (s *DashboardService) recordReleaseLifts(r *http.Request, lifted []decisions.Incident, ip netip.Addr, rec *audit_log.Rec) {
	seen := map[decisions.Incident]bool{}
	for _, incident := range lifted {
		if seen[incident] {
			continue
		}
		seen[incident] = true
		e := s.newAuditEntry(r, "block.lift", "releaseClient")
		e.Subject, e.Incident, e.Before = incident.String(), incident, map[string]any{"client": ip.String()}
		rec.Add(e)
	}
}

// recordRelease writes client.release with what the release set: the
// exception, and the allowlist entry with its own audit entry.
func (s *DashboardService) recordRelease(ctx context.Context, r *http.Request, p *releasePlan, rec *audit_log.Rec) error {
	e := s.newAuditEntry(r, "client.release", "releaseClient")
	state := map[string]any{"client": p.ip.String(), "allow": p.req.Allow}
	if p.req.Scenario != "" {
		state["scenario"] = p.req.Scenario
	}
	if p.req.LimitID != "" {
		state["limit_id"] = p.req.LimitID
	}
	if p.exception != nil {
		state["until"] = timeText(p.exception.Expires)
		if err := s.store.AddException(ctx, *p.exception); err != nil {
			return err
		}
	}
	e.After = state
	rec.Add(e)
	if p.allow != nil {
		if err := s.store.AddAllow(ctx, p.allow); err != nil {
			return err
		}
		e := s.newAuditEntry(r, "allowlist.add", "releaseClient")
		e.Subject, e.After = p.allow.ID, p.allow.AuditState()
		rec.Add(e)
	}
	return nil
}

// finishRelease applies what the committed change means in memory.
func (s *DashboardService) finishRelease(ctx context.Context, p *releasePlan, res *releaseResult) {
	if p.exception != nil {
		s.releasedClients.Add(p.ip, p.exception.Sources, p.exception.Expires)
		res.ExceptionUntil, res.ExceptionSources = timeTextOrNil(p.exception.Expires), p.exception.Sources
	}
	if p.allow != nil {
		s.reloadAllow(ctx)
		res.AllowlistEntry = &p.allow.ID
	}
}

func (s *DashboardService) releaseClient(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	var req releaseRequest
	if !decode(w, r, &req) {
		return
	}
	ip, ok := parseIP(w, req.IP, "/ip")
	if !ok {
		return
	}
	if !s.releaseInput(w, &req) {
		return
	}
	ctx, now := r.Context(), s.now()
	plan, ok := s.releasePlanOf(w, req, ip, now)
	if !ok {
		return
	}
	res := releaseResult{IP: ip.String()}
	err := s.blocks.Release(ip, func(ended int, incidents []decisions.Incident) error {
		res.BlocksEnded = ended
		return s.releaseTx(ctx, r, plan, incidents)
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	// After the transaction: what the change means in memory.
	s.finishRelease(ctx, plan, &res)
	if s.log != nil {
		s.log.Info("client released in the dashboard", "ip", ip.String(), "blocks_ended", res.BlocksEnded, "allow", req.Allow)
	}
	writeJSON(w, 200, res)
}

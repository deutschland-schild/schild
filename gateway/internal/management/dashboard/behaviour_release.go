package dashboard

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// ---------------------------------------------------------------- release

// ReleaseRequest releases a client.
type ReleaseRequest struct {
	IP       string `json:"ip"`
	Scenario string `json:"scenario,omitempty"`
	LimitID  string `json:"limit_id,omitempty"`
	Allow    string `json:"allow,omitempty"`
	TTL      string `json:"ttl,omitempty"`
	Label    string `json:"label,omitempty"`
}

// ReleaseResult is what a release did.
type ReleaseResult struct {
	IP               string   `json:"ip"`
	BlocksEnded      int      `json:"blocks_ended"`
	ExceptionUntil   *string  `json:"exception_until,omitempty"`
	ExceptionSources []string `json:"exception_sources,omitempty"`
	AllowlistEntry   *string  `json:"allowlist_entry"`
}

// releasePlan is what a release sets next to the end of the blocks: an
// exception for a while, or an own IP for good. It is built before anything
// ends, and holds what the audit entries and the answer name.
type releasePlan struct {
	req       ReleaseRequest
	ip        netip.Addr
	now       time.Time
	exception *store.Exception
	allow     *store.AllowEntry
}

// releaseInput validates the request of a release; false answers the problem.
func (s *Server) releaseInput(w http.ResponseWriter, req *ReleaseRequest) bool {
	if req.Allow == "" {
		req.Allow = "none"
	}
	if req.TTL == "" {
		req.TTL = "7d"
	}
	var fe []FieldError
	if req.Allow != "none" && req.Allow != "exception" && req.Allow != "permanent" {
		fe = append(fe, FieldError{Pointer: "/allow", Detail: "none, exception oder permanent"})
	}
	if req.TTL != "24h" && req.TTL != "7d" && req.TTL != "30d" {
		fe = append(fe, FieldError{Pointer: "/ttl", Detail: "24h, 7d oder 30d"})
	}
	if req.Scenario != "" && (&config.BehaviourScenarios{}).Get(req.Scenario) == nil {
		fe = append(fe, FieldError{Pointer: "/scenario", Detail: "unbekanntes Szenario"})
	}
	if req.LimitID != "" && s.findLimit(req.LimitID) == nil {
		fe = append(fe, FieldError{Pointer: "/limit_id", Detail: "unbekanntes Limit"})
	}
	if len(req.Label) > 64 {
		fe = append(fe, FieldError{Pointer: "/label", Detail: "höchstens 64 Zeichen"})
	}
	if len(fe) > 0 {
		invalid(w, "Diese Freigabe ist so nicht möglich.", fe...)
		return false
	}
	return true
}

// releasePlanOf builds what the release sets next to the end of the blocks:
// an exception for a while, or an own IP for good.
func (s *Server) releasePlanOf(w http.ResponseWriter, req ReleaseRequest, ip netip.Addr, now time.Time) (*releasePlan, bool) {
	p := &releasePlan{req: req, ip: ip, now: now}
	switch req.Allow {
	case "exception":
		p.exception = releaseException(req, ip, now)
	case "permanent":
		allow, errs := allowlist.Validate(allowlist.Input{IP: ip.String(), Label: releaseLabel(req.Label), Level: allowlist.NoBlock, TTL: "never"}, now)
		if len(errs) > 0 {
			invalid(w, "Diese Adresse lässt sich nicht dauerhaft erlauben.")
			return nil, false
		}
		allow.Source = "dashboard"
		allow.ID = store.NewID("al_")
		p.allow = allow
	}
	return p, true
}

// releaseException is the exception of a release: for the scenario or the
// limit it names, for every behaviour source without one.
func releaseException(req ReleaseRequest, ip netip.Addr, now time.Time) *store.Exception {
	srcs := []string{"behaviour", "ratelimit"}
	switch {
	case req.Scenario != "":
		srcs = []string{"behaviour:" + req.Scenario}
	case req.LimitID != "":
		srcs = []string{"ratelimit:" + req.LimitID}
	}
	days := map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}[req.TTL]
	return &store.Exception{IP: ip.String(), Sources: srcs, Expires: now.Add(days)}
}

// releaseLabel is the label of the allowlist entry a release makes.
func releaseLabel(label string) string {
	if label == "" {
		return "Freigabe Verhalten"
	}
	return label
}

// releaseTx ends the blocks and writes the release, what it sets and their
// audit entries as one change. On a node of a group the release ends every
// block the group holds of this client, also one that does not run on this
// node: the incidents the group holds (held) and the incidents of the blocks
// that ended here are the lifts, one step with the end of the blocks. A
// single gateway notes no lift for a group, and still opens the transaction
// (contracts/audit.md section 2: one block.lift per incident,
// client.release, allowlist.add).
func (s *Server) releaseTx(ctx context.Context, r *http.Request, p *releasePlan, held []string, res *ReleaseResult) error {
	ended, incidents := s.Behaviour.ReleaseIncidents(p.ip)
	res.BlocksEnded = ended
	lifted := append(held, incidents...)
	return s.Audit.Tx(ctx, func(txCtx context.Context, rec *auditlog.Rec) error {
		if err := s.St.NoteLifts(txCtx, p.now, lifted...); err != nil {
			return err
		}
		s.recordReleaseLifts(r, lifted, p.ip, rec)
		return s.recordRelease(txCtx, r, p, rec)
	})
}

// recordReleaseLifts writes one block.lift per incident, once each.
func (s *Server) recordReleaseLifts(r *http.Request, lifted []string, ip netip.Addr, rec *auditlog.Rec) {
	seen := map[string]bool{}
	for _, incident := range lifted {
		if seen[incident] {
			continue
		}
		seen[incident] = true
		e := s.entry(r, "block.lift", "releaseClient")
		e.Subject, e.Incident, e.Before = incident, incident, map[string]any{"client": ip.String()}
		rec.Add(e)
	}
}

// recordRelease writes client.release with what the release set: the
// exception, and the allowlist entry with its own audit entry.
func (s *Server) recordRelease(ctx context.Context, r *http.Request, p *releasePlan, rec *auditlog.Rec) error {
	e := s.entry(r, "client.release", "releaseClient")
	state := map[string]any{"client": p.ip.String(), "allow": p.req.Allow}
	if p.req.Scenario != "" {
		state["scenario"] = p.req.Scenario
	}
	if p.req.LimitID != "" {
		state["limit_id"] = p.req.LimitID
	}
	if p.exception != nil {
		state["until"] = ts(p.exception.Expires)
		if err := s.St.AddException(ctx, *p.exception); err != nil {
			return err
		}
	}
	e.After = state
	rec.Add(e)
	if p.allow != nil {
		if err := s.St.AddAllow(ctx, p.allow); err != nil {
			return err
		}
		e := s.entry(r, "allowlist.add", "releaseClient")
		e.Subject, e.After = p.allow.ID, allowState(p.allow)
		rec.Add(e)
	}
	return nil
}

// finishRelease applies what the committed change means in memory.
func (s *Server) finishRelease(ctx context.Context, p *releasePlan, res *ReleaseResult) {
	if p.exception != nil {
		if s.Gate != nil {
			s.Gate.Exceptions.Add(p.ip, p.exception.Sources, p.exception.Expires)
		}
		res.ExceptionUntil, res.ExceptionSources = tsp(p.exception.Expires), p.exception.Sources
	}
	if p.allow != nil {
		s.reloadAllow(ctx)
		res.AllowlistEntry = &p.allow.ID
	}
}

func (s *Server) releaseClient(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	var req ReleaseRequest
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
	res := ReleaseResult{IP: ip.String()}
	release := func(held []string) error { return s.releaseTx(ctx, r, plan, held, &res) }
	var err error
	if s.ClientBlocks != nil {
		err = s.ClientBlocks(ip, release)
	} else {
		err = release(nil)
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	// After the transaction: what the change means in memory.
	s.finishRelease(ctx, plan, &res)
	if s.Log != nil {
		s.Log.Info("client released in the dashboard", "ip", ip.String(), "blocks_ended", res.BlocksEnded, "allow", req.Allow)
	}
	writeJSON(w, 200, res)
}

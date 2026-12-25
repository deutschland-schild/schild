package request_path

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/recheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_counters"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// New returns a gate.
func New(s Settings) *Gate {
	g := &Gate{Now: time.Now, Counters: new(request_counters.RequestCounters)}
	g.UseModules(NoModules())
	g.SetSettings(s)
	return g
}

// SetSettings swaps the runtime settings.
func (g *Gate) SetSettings(s Settings) {
	if s.EventsPerSecond == 0 {
		s.EventsPerSecond = 20
	}
	if s.SampleRate == 0 {
		s.SampleRate = 0.01
	}
	s.Body = admission.WithBodyDefaults(s.Body)
	s.Requests = admission.WithRequestDefaults(s.Requests)
	g.settings.Store(&s)
}

// Settings returns the current settings.
func (g *Gate) Settings() Settings { return *g.settings.Load() }

// SetReady marks the gate ready (after the first rules exist).
func (g *Gate) SetReady(v bool) { g.ready.Store(v) }

// rulesOff reports that a request may pass without the module schild.waf, because the operator
// switched every rule repository off. The hard limits, the behaviour scenarios and the login
// detection work as ever.
func (g *Gate) rulesOff() bool { return g.RulesOff != nil && g.RulesOff() }

// Loaded reports whether the gate can inspect requests: there are rules, or the
// operator wants none.
func (g *Gate) Loaded() bool {
	if !g.ready.Load() {
		return false
	}
	if m := g.mods.Load(); !m.nobodyInspects() {
		return m.WAF.Ready()
	}
	return g.rulesOff()
}

// Ready reports readiness: Loaded, and in a group the node is in service. A node is out
// of service until its first sync and while it drains (ADR-0010).
func (g *Gate) Ready() bool { return g.Loaded() && g.mods.Load().Group.InService() }

// Health paths answered on the proxy port without inspection.
const (
	HealthPath = "/.schild/healthz"
	ReadyPath  = "/.schild/readyz"
)

// Handler wraps next (the reverse proxy).
func (g *Gate) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.Serve(w, r, next) })
}

// Serve handles one request.
func (g *Gate) Serve(w http.ResponseWriter, r *http.Request, next http.Handler) {
	g.serve(w, r, next, nil, "")
}

// ServeChecked is Serve for the Caddy adapter: st (nil: none) is shared by every schild
// check of the request.
func (g *Gate) ServeChecked(w http.ResponseWriter, r *http.Request, next http.Handler, st *recheck.Recheck) {
	g.serve(w, r, next, st, "")
}

// ServeRouted is ServeChecked for a request Caddy routed to the site block
// of website (ingress mode, FEAT-04): the access lock and crawler control decide
// by that website, not by a second reading of the Host header. An empty
// website reads the Host as ServeChecked does.
func (g *Gate) ServeRouted(w http.ResponseWriter, r *http.Request, next http.Handler, st *recheck.Recheck, website string) {
	g.serve(w, r, next, st, website)
}

// serve is the request path in stages: start (health, re-check bookkeeping and
// attribution), guardStop (the stages before any WAF work), allowBypass (an
// allowlist level that skips the WAF), evaluate (the inspection by the rules),
// decideRequest (the rule decision and stop policies) and handover (the body
// hand-over and forwarding). A stage that ends the request writes the answer
// itself.
func (g *Gate) serve(w http.ResponseWriter, r *http.Request, next http.Handler, st *recheck.Recheck, website string) {
	if g.mods.Load().Group.Leaving() {
		// The node stops soon. A client that keeps connections open through a balancer
		// leaves before that, and none of its requests is cut (finding F3 of the lab
		// measurement). On HTTP/2 the server turns the header into a GOAWAY.
		w.Header().Set("Connection", "close")
	}
	if r.URL.Path == HealthPath || r.URL.Path == ReadyPath {
		g.health(w, r)
		return
	}
	set := g.settings.Load()
	state := g.start(w, r, set, st, website)
	w = &state.sw
	defer state.leaveUnfinished()
	if g.guardStop(w, r, state) {
		return
	}
	// Comes before any WAF work and before the allowlist level that skips it:
	// the memory of a waiting request does not depend on who sent it (ADR-0003).
	if !g.admitRequest(w, r, state, set) {
		return
	}
	defer state.endRequest()
	if g.allowBypass(r, state, next) {
		return
	}
	var ev requestEval
	// Closing removes the temp files of the body, so its held bytes end there
	// (requestEval.bodyGone). handover closes earlier, a request that was refused
	// here.
	defer ev.close()
	if !g.evaluate(w, r, state, set, &ev) {
		return
	}
	if !g.decideRequest(w, r, state, &ev) {
		return
	}
	g.handover(w, r, next, state, &ev)
}

// allowBypass forwards a request whose allowlist level skips the WAF
// (allow.BypassWAF): it is answered as passed without any inspection.
func (g *Gate) allowBypass(r *http.Request, state *requestState, next http.Handler) bool {
	if state.Facts.Allowlist.Level != allow.BypassWAF {
		return false
	}
	state.Outcome = decide.Passed
	g.forward(r, next, state)
	return true
}

// requestEval is the state of one evaluation: what inspected the request, with
// the body it read. It lives only between evaluate and handover.
type requestEval struct {
	inspection hot_path.Inspection  // nil before evaluate got so far
	hits       []decide.Hit         // of its findings
	guard      *admission.BodyGuard // nil without a body
	// handedOver: a copy of the body goes to the backend and stays held.
	handedOver bool
}

// bodyGone is called when nothing is left of the body in the inspection. After
// a timeout that is later, on another goroutine: handover never runs then.
func (ev *requestEval) bodyGone() {
	if ev.handedOver {
		ev.guard.Settle(ev.inspection.BodyBytes())
		return
	}
	ev.guard.Release()
}

// close is safe to call more than once.
func (ev *requestEval) close() {
	if ev.inspection != nil {
		_ = ev.inspection.Close()
	}
}

// start creates the state of the request, wraps the writer and the body, and
// attributes the client: address, optional trusted-proxy request id,
// geolocation and allowlist. website is that of the Caddy route in ingress mode
// (ServeRouted), and "" takes the one of the Host header (attribution).
func (g *Gate) start(w http.ResponseWriter, r *http.Request, set *Settings, st *recheck.Recheck, website string) *requestState {
	state := &requestState{gate: g, mods: g.mods.Load(), recheck: st, place: st.Begin()}
	state.Request = r
	facts := &state.Facts
	facts.Start, facts.EventID, facts.Mode = g.Now(), msg.NewID(), set.Mode
	facts.Website = g.Attribution.WebsiteOf(r, website)
	if st != nil {
		state.Request = recheck.AsChecked(r)
	}
	state.sw = statusWriter{ResponseWriter: w, status: http.StatusOK}
	if r.Body != nil && r.Body != http.NoBody {
		state.body.rc = r.Body
		r.Body = &state.body
	}
	g.Attribution.EnterClient(facts, r, set.Resolver)
	facts.Geo = state.mods.Geo.Lookup(facts.Client)
	facts.Allowlist = state.mods.Allowlist.Lookup(facts.Client, facts.Website, facts.Start)
	return state
}

// guardStop runs the stages that stop a request before any WAF work: the
// access lock, the browser verification endpoints, named crawlers, the
// addresses blocked for the website, the behaviour scenarios and browser
// verification. It reports whether the request was answered here.
func (g *Gate) guardStop(w http.ResponseWriter, r *http.Request, state *requestState) bool {
	// The access lock comes before everything that could pass a request on (FEAT-09):
	// nothing of a locked website reaches the app without a way in.
	if g.answered(w, r, state, state.mods.AccessLock.AnswerLockedWebsite(r, state.Facts)) {
		return true
	}
	// Browser verification endpoints ({prefix}verify and {prefix}continue).
	if g.humanCheckAnswered(w, r, state, state.mods.HumanCheck.AnswerEndpoint(r, state.Facts)) {
		return true
	}
	// Crawlers that name themselves, before any work for them (FEAT-07).
	if g.crawlerStop(w, r, state) {
		return true
	}
	// What the owner of the website has blocked for it (FEAT-04). An own address wins.
	if !state.Facts.FromOwnAddress() && g.answered(w, r, state, state.mods.BlockedAddresses.AnswerBlockedAddress(r, state.Facts)) {
		return true
	}
	// Blocks of the client for all websites, and rate limits (FEAT-04 to FEAT-06).
	if state.Facts.Client.IsValid() {
		watched, result := state.mods.Behaviour.Answer(r, state.Facts)
		if g.answered(w, r, state, result) {
			return true
		}
		state.watched, state.BehaviourOverObservedLimit = watched, result.Outcome == hot_path.WouldHaveBlocked
	}
	// Browser verification ("Kurze Prüfung") and Under Attack (ADR-0017 v1_cut).
	return g.humanCheckAnswered(w, r, state, state.mods.HumanCheck.Answer(r, state.Facts, state.BehaviourOverObservedLimit))
}

// evaluate has the request inspected and maps every limit to its answer. It
// reports whether the request was inspected and may go on; every refusal has
// been written.
func (g *Gate) evaluate(w http.ResponseWriter, r *http.Request, state *requestState, set *Settings, ev *requestEval) bool {
	// Only a build that inspects nothing may pass a request without rules. A
	// module without rules yet never does.
	withoutRules := state.mods.nobodyInspects() && g.rulesOff()
	if !withoutRules && !state.mods.WAF.Ready() {
		// No rules yet (startup): fail closed, never pass uninspected.
		state.limit = hard_limits.ErrTimeout
		state.NotReady = true
		g.block(w, r, state)
		return false
	}
	if hard_limits.HasBody(r) {
		// Admission comes before any WAF work, so a refused client costs no
		// transaction (ADR-0003). The count ends with the read, at the latest here.
		if !g.admitBody(w, r, state, set) {
			return false
		}
		defer state.endRead()
	}
	state.WAFInspected = !withoutRules
	if err := hard_limits.Precheck(r, set.Limits); err != nil {
		state.limit, _ = hard_limits.IsLimit(err)
		g.block(w, r, state)
		return false
	}
	if err := g.inspect(r, state, set, ev, withoutRules); err != nil {
		g.refuseUninspected(w, r, state, ev, err)
		return false
	}
	return true
}

// inspect puts the ADR-0003 guard around the body and has the rules read it, or
// holds the body itself without rules. The inspection belongs to ev also after
// an error.
func (g *Gate) inspect(r *http.Request, state *requestState, set *Settings, ev *requestEval, withoutRules bool) (err error) {
	if hard_limits.HasBody(r) {
		body := r.Body
		ev.guard = g.admission.NewBodyGuard(r, state.admission, set.Body, g.Metrics)
		r.Body = ev.guard
		defer func() {
			ev.guard.Finish()
			r.Body = body
		}()
	}
	request := hot_path.InspectRequest{Facts: state.Facts, Limits: set.Limits, BodyGone: ev.bodyGone}
	if withoutRules {
		ev.inspection, err = admission.HoldBody(r, request)
	} else {
		ev.inspection, err = state.mods.WAF.Inspect(r, request)
	}
	found := ev.inspection.Findings()
	state.enterFindings(found)
	state.WAFDuration, ev.hits = ev.inspection.Duration(), found.Hits
	state.rulesHaveResult = err == nil || isEvaluationError(err, hot_path.EvaluationOfBrokenBody, hot_path.EvaluationOfTooManyArguments)
	return err
}

func isEvaluationError(err error, failures ...hot_path.EvaluationFailure) bool {
	var evaluation *hot_path.EvaluationError
	return errors.As(err, &evaluation) && slices.Contains(failures, evaluation.Failure)
}

// refuseUninspected answers a request whose inspection failed: it never passes.
func (g *Gate) refuseUninspected(w http.ResponseWriter, r *http.Request, state *requestState, ev *requestEval, err error) {
	var read *hot_path.BodyReadError
	switch {
	case errors.As(err, &read):
		state.limit = ev.guard.Verdict(r, read.Err)
		if state.limit == hard_limits.ErrClientGone {
			g.clientGone(w, state)
			return
		}
		state.quiet = state.limit == hard_limits.ErrBodyBusy
	case isEvaluationError(err, hot_path.EvaluationFoundNoSlot):
		state.limit = hard_limits.ErrBusy
	case isEvaluationError(err, hot_path.EvaluationOfBrokenBody):
		state.limit = hard_limits.ErrBodyUnparseable
	case isEvaluationError(err, hot_path.EvaluationOfTooManyArguments):
		state.limit = hard_limits.ErrTooManyArgs
	default: // it took too long, it broke, or an error nobody expects
		state.limit = hard_limits.ErrTimeout
		state.NotReady = isEvaluationError(err, hot_path.EvaluationHasNoRules)
	}
	g.block(w, r, state)
}

// decideRequest computes the decision of an evaluated request and answers it
// when the request is stopped: a block, a shape block or an account slowdown.
// It reports whether the request may be forwarded.
func (g *Gate) decideRequest(w http.ResponseWriter, r *http.Request, state *requestState, ev *requestEval) bool {
	state.enterDecision(decide.Decide(decide.Input{Allow: state.Facts.Allowlist.Level, Hits: ev.hits, AnyMatch: len(state.WAFRuleKeys) > 0}))
	if state.Outcome == decide.Blocked {
		g.block(w, r, state)
		return false
	}
	if state.watched == nil {
		return true
	}
	inspected := hot_path.InspectedRequest{CountedRules: state.WAFCountedRules}
	if len(state.WAFRuleKeys) > 0 && !state.Facts.FromOwnAddress() {
		inspected.Parameters = ev.inspection.Parameters()
	}
	if hard_limits.HasBody(r) {
		inspected.Body = ev.inspection.Body
	}
	return !g.answered(w, r, state, state.watched.AnswerInspected(r, inspected))
}

// handover gives the body to the backend, closes the inspection before the
// backend answers and forwards the request. The body leaves the inspection
// first and stays counted until the request ended (ADR-0003).
func (g *Gate) handover(w http.ResponseWriter, r *http.Request, next http.Handler, state *requestState, ev *requestEval) {
	// The transaction of the rules holds every transformed argument value of the
	// evaluation (Coraza's per-phase cache, tens of MiB for a request with
	// many arguments) and a text body as a string. Close it before the backend
	// answers, so a slow backend does not keep that memory alive.
	var wb *admission.WaitingBody
	n := ev.inspection.BodyBytes()
	body, err := ev.inspection.Body()
	if err == nil && body != nil {
		wb, err = admission.NewWaitingBody(body, n)
	}
	if err != nil {
		// The copy failed on our disk: the client is not at fault.
		state.limit, state.quiet = hard_limits.ErrBodyBusy, true
		g.block(w, r, state)
		return
	}
	if wb != nil {
		defer g.admission.WaitWithBody(state.Facts.Client, n, g.Metrics).End()
		orig := r.Body
		r.Body = struct {
			io.Reader
			io.Closer
		}{wb, orig}
	}
	ev.handedOver = true
	ev.close()
	defer func() {
		wb.Remove()
		ev.guard.Release()
	}()
	g.forward(r, next, state)
}

func (g *Gate) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == ReadyPath && !g.Ready() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "not ready\n")
		return
	}
	_, _ = io.WriteString(w, "ok\n")
}

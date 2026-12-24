package gate

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_counters"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// New returns a gate. Call Run to start the incident writer.
func New(s Settings) *Gate {
	g := &Gate{Now: time.Now, incidents: make(chan *store.Incident, 4096), flushes: make(chan chan struct{}), Counters: new(request_counters.RequestCounters),
		agg: newAggregator(storage.MaxOpenAggregates)}
	g.UseModules(NoModules())
	g.sessionKey = make([]byte, 32)
	_, _ = rand.Read(g.sessionKey)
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
	s.Body = normBody(s.Body)
	s.Requests = normRequests(s.Requests)
	g.settings.Store(&s)
}

// Settings returns the current settings.
func (g *Gate) Settings() Settings { return *g.settings.Load() }

// SetReady marks the gate ready (after the first rules exist).
func (g *Gate) SetReady(v bool) { g.ready.Store(v) }

// Loaded reports whether the gate can inspect requests: there are rules, or the
// operator wants none.
func (g *Gate) Loaded() bool {
	if !g.ready.Load() {
		return false
	}
	if m := g.mods.Load(); !m.nobodyInspects() {
		return m.Inspect.Ready()
	}
	return g.rulesOff()
}

// Ready reports readiness: Loaded, and in a group the node is in service. A node is out
// of service until its first sync and while it drains (ADR-0010).
func (g *Gate) Ready() bool { return g.Loaded() && g.mods.Load().Group.InService() }

// RunIncidents writes incidents until ctx ends.
func (g *Gate) RunIncidents(ctx context.Context, st *store.Store) {
	tick := time.NewTicker(ratelog.Interval)
	defer tick.Stop()
	hits := time.NewTicker(aggFlushInterval)
	defer hits.Stop()
	insert := func(ctx context.Context, in *store.Incident) {
		if in.Site == "" && in.Host != "" && g.Sites != nil {
			in.Site = g.Sites.ID(in.Host)
		}
		if err := st.InsertIncident(ctx, in); err != nil {
			g.storeErrs.LogAt(g.Log, g.Now(), slog.LevelError, "store incident", "err", err)
		}
	}
	// drain inserts what is queued now, so the hits of a flush find the
	// rows of their incidents.
	drain := func(ctx context.Context) {
		for {
			select {
			case in := <-g.incidents:
				insert(ctx, in)
			default:
				return
			}
		}
	}
	for {
		select {
		case <-tick.C:
			g.drops.Flush(g.Log, g.Now(), slog.LevelWarn, msgIncidentQueueFull)
		case <-hits.C:
			drain(ctx)
			g.flushHits(ctx, st)
		case done := <-g.flushes:
			drain(ctx)
			g.flushHits(ctx, st)
			close(done)
		case <-ctx.Done():
			g.drops.Flush(g.Log, g.Now().Add(ratelog.Interval), slog.LevelWarn, msgIncidentQueueFull)
			drain(context.Background())
			g.flushHits(context.Background(), st)
			return
		case in := <-g.incidents:
			insert(ctx, in)
		}
	}
}

// FlushIncidents has the incident writer (RunIncidents) store every queued
// incident and fold every pending aggregation hit now, and waits for it
// or ctx. Tests and harnesses use it instead of waiting for the next
// aggFlushInterval tick.
func (g *Gate) FlushIncidents(ctx context.Context) {
	done := make(chan struct{})
	select {
	case g.flushes <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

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

// serve is the request path in stages: start (health, re-check bookkeeping and
// attribution), guardStop (the stages before any WAF work), allowBypass (an
// allowlist level that skips the WAF), evaluate (the inspection by the rules),
// decideRequest (the rule decision and stop policies) and handover (the body
// hand-over and forwarding). A stage that ends the request writes the answer
// itself.
func (g *Gate) serve(w http.ResponseWriter, r *http.Request, next http.Handler, st *Recheck, website string) {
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
	ri := g.start(w, r, set, st, website)
	w = &ri.sw
	if st != nil {
		defer g.leaveUnfinished(ri, r)
	}
	if g.guardStop(w, r, ri) {
		return
	}
	// Comes before any WAF work and before the allowlist level that skips it:
	// the memory of a waiting request does not depend on who sent it (ADR-0003).
	if !g.admitRequest(w, r, ri, set) {
		return
	}
	defer ri.endRequest()
	if g.allowBypass(r, ri, next) {
		return
	}
	var ev requestEval
	// Closing removes the temp files of the body, so its held bytes end there
	// (requestEval.bodyGone). handover closes earlier, a request that was refused
	// here.
	defer ev.close()
	if !g.evaluate(w, r, ri, set, &ev) {
		return
	}
	if !g.decideRequest(w, r, ri, &ev) {
		return
	}
	g.handover(w, r, next, ri, &ev)
}

// allowBypass forwards a request whose allowlist level skips the WAF
// (decide.AllowBypassWAF): it is answered as passed without any inspection.
func (g *Gate) allowBypass(r *http.Request, ri *reqInfo, next http.Handler) bool {
	if ri.facts.Allowlist.Level != decide.AllowBypassWAF {
		return false
	}
	ri.decision = decide.Output{Outcome: decide.Passed}
	g.forward(r, next, ri)
	return true
}

// requestEval is the state of one evaluation: what inspected the request, with
// the body it read. It lives only between evaluate and handover.
type requestEval struct {
	inspection hot_path.Inspection // nil before evaluate got so far
	guard      *bodyGuard          // nil without a body
	// handedOver: a copy of the body goes to the backend and stays held.
	handedOver bool
}

// bodyGone is called when nothing is left of the body in the inspection. After
// a timeout that is later, on another goroutine: handover never runs then.
func (ev *requestEval) bodyGone() {
	if ev.handedOver {
		ev.guard.settle(ev.inspection.BodyBytes())
		return
	}
	ev.guard.release()
}

// close is safe to call more than once.
func (ev *requestEval) close() {
	if ev.inspection != nil {
		_ = ev.inspection.Close()
	}
}

// start creates the request info, wraps the writer and the body, and
// attributes the client: address, optional trusted-proxy request id,
// geolocation and allowlist. website is that of the Caddy route in ingress mode
// (ServeRouted), and "" takes the one of the Host header.
func (g *Gate) start(w http.ResponseWriter, r *http.Request, set *Settings, st *Recheck, website string) *reqInfo {
	ri := &reqInfo{mods: g.mods.Load()}
	facts := &ri.facts
	facts.Start, facts.EventID, facts.Mode = g.Now(), msg.NewID(), set.Mode
	if facts.Website = website; website == "" {
		facts.Website = g.websiteOf(r.Host)
	}
	if st != nil {
		ri.recheck, ri.req = st, inspected(r)
		st.enter(ri)
	}
	ri.sw = statusWriter{ResponseWriter: w, status: http.StatusOK}
	if r.Body != nil && r.Body != http.NoBody {
		ri.body.rc = r.Body
		r.Body = &ri.body
	}
	client := set.Resolver.Resolve(r)
	g.Proxies.Note(facts.Start, client.Ignored)
	facts.Client, facts.ClientPort, facts.ClientAttribution = client.IP, client.Port, client.Attribution
	facts.ClientIsProxy = set.Resolver.Trusted(client.IP)
	facts.PeerIsProxy = client.Peer.IsValid() && set.Resolver.Trusted(client.Peer)
	facts.RequestID = facts.EventID
	// A trusted front proxy's request id joins the local event to the proxy's
	// logs (and the test lab's ground truth). Local only.
	if v := r.Header.Get("X-Request-Id"); v != "" && requestIDRe.MatchString(v) && facts.PeerIsProxy {
		facts.RequestID = v
	}
	facts.Geo = ri.mods.Geo.Lookup(facts.Client)
	facts.Allowlist = ri.mods.Allowlist.Lookup(facts.Client, facts.Website, facts.Start)
	return ri
}

// guardStop runs the stages that stop a request before any WAF work: the
// access lock, the browser verification endpoints, named crawlers, the
// addresses blocked for the website, the behaviour scenarios and browser
// verification. It reports whether the request was answered here.
func (g *Gate) guardStop(w http.ResponseWriter, r *http.Request, ri *reqInfo) bool {
	// The access lock comes before everything that could pass a request on (FEAT-09):
	// nothing of a locked website reaches the app without a way in.
	if g.answered(w, r, ri, ri.mods.AccessLock.Answer(r, ri.facts)) {
		return true
	}
	// Browser verification endpoints ({prefix}verify and {prefix}continue).
	if g.answered(w, r, ri, ri.mods.HumanCheck.AnswerEndpoint(r, ri.facts)) {
		return true
	}
	// Crawlers that name themselves, before any work for them (FEAT-07).
	if g.crawlerStop(w, r, ri) {
		return true
	}
	// What the owner of the website has blocked for it (FEAT-04). An own address wins.
	if !ri.facts.FromOwnAddress() && g.answered(w, r, ri, ri.mods.BlockedAddresses.Answer(r, ri.facts)) {
		return true
	}
	// Blocks of the client for all websites, and rate limits (FEAT-04 to FEAT-06).
	if ri.facts.Client.IsValid() {
		watched, result := ri.mods.Behaviour.Answer(r, ri.facts)
		if g.answered(w, r, ri, result) {
			return true
		}
		ri.watched, ri.wouldRL = watched, result.Outcome == hot_path.WouldHaveBlocked
	}
	// Browser verification ("Kurze Prüfung") and Under Attack (ADR-0017 v1_cut).
	return g.answered(w, r, ri, ri.mods.HumanCheck.Answer(r, ri.facts, ri.wouldRL))
}

// evaluate has the request inspected and maps every limit to its answer. It
// reports whether the request was inspected and may go on; every refusal has
// been written.
func (g *Gate) evaluate(w http.ResponseWriter, r *http.Request, ri *reqInfo, set *Settings, ev *requestEval) bool {
	// Only a build that inspects nothing may pass a request without rules. A
	// module without rules yet never does.
	withoutRules := ri.mods.nobodyInspects() && g.rulesOff()
	if !withoutRules && !ri.mods.Inspect.Ready() {
		// No rules yet (startup): fail closed, never pass uninspected.
		ri.limit = hard_limits.ErrTimeout
		ri.notReady = true
		g.block(w, r, ri)
		return false
	}
	if hard_limits.HasBody(r) {
		// Admission comes before any WAF work, so a refused client costs no
		// transaction (ADR-0003). The count ends with the read, at the latest here.
		if !g.admitBody(w, r, ri, set) {
			return false
		}
		defer ri.endRead()
	}
	ri.evaluated = !withoutRules
	if err := hard_limits.Precheck(r, set.Limits); err != nil {
		ri.limit, _ = hard_limits.IsLimit(err)
		g.block(w, r, ri)
		return false
	}
	if err := g.inspect(r, ri, set, ev, withoutRules); err != nil {
		g.refuseUninspected(w, r, ri, ev, err)
		return false
	}
	return true
}

// inspect puts the ADR-0003 guard around the body and has the rules read it, or
// holds the body itself without rules. The inspection belongs to ev also after
// an error.
func (g *Gate) inspect(r *http.Request, ri *reqInfo, set *Settings, ev *requestEval, withoutRules bool) (err error) {
	if hard_limits.HasBody(r) {
		body := r.Body
		ev.guard = g.newBodyGuard(r, ri, set)
		r.Body = ev.guard
		defer func() {
			ev.guard.finish()
			r.Body = body
		}()
	}
	request := hot_path.InspectRequest{Facts: ri.facts, Limits: set.Limits, BodyGone: ev.bodyGone}
	if withoutRules {
		ev.inspection, err = holdBody(r, request)
	} else {
		ev.inspection, err = ri.mods.Inspect.Inspect(r, request)
	}
	ri.wafTime, ri.found = ev.inspection.Duration(), ev.inspection.Findings()
	ri.inspected = err == nil || isEvaluationError(err, hot_path.EvaluationOfBrokenBody, hot_path.EvaluationOfTooManyArguments)
	return err
}

func isEvaluationError(err error, failures ...hot_path.EvaluationFailure) bool {
	var evaluation *hot_path.EvaluationError
	return errors.As(err, &evaluation) && slices.Contains(failures, evaluation.Failure)
}

// refuseUninspected answers a request whose inspection failed: it never passes.
func (g *Gate) refuseUninspected(w http.ResponseWriter, r *http.Request, ri *reqInfo, ev *requestEval, err error) {
	var read *hot_path.BodyReadError
	switch {
	case errors.As(err, &read):
		ri.limit = ev.guard.verdict(r, read.Err)
		if ri.limit == hard_limits.ErrClientGone {
			g.clientGone(w, r, ri)
			return
		}
		ri.quiet = ri.limit == hard_limits.ErrBodyBusy
	case isEvaluationError(err, hot_path.EvaluationFoundNoSlot):
		ri.limit = hard_limits.ErrBusy
	case isEvaluationError(err, hot_path.EvaluationOfBrokenBody):
		ri.limit = hard_limits.ErrBodyUnparseable
	case isEvaluationError(err, hot_path.EvaluationOfTooManyArguments):
		ri.limit = hard_limits.ErrTooManyArgs
	default: // it took too long, it broke, or an error nobody expects
		ri.limit = hard_limits.ErrTimeout
		ri.notReady = isEvaluationError(err, hot_path.EvaluationHasNoRules)
	}
	g.block(w, r, ri)
}

// decideRequest computes the decision of an evaluated request and answers it
// when the request is stopped: a block, a shape block or an account slowdown.
// It reports whether the request may be forwarded.
func (g *Gate) decideRequest(w http.ResponseWriter, r *http.Request, ri *reqInfo, ev *requestEval) bool {
	ri.decision = decide.Decide(decide.Input{Allow: ri.facts.Allowlist.Level, Hits: ri.found.Hits, AnyMatch: len(ri.found.RuleKeys) > 0})
	if ri.decision.Outcome == decide.Blocked {
		g.block(w, r, ri)
		return false
	}
	if ri.watched == nil {
		return true
	}
	inspected := hot_path.InspectedRequest{CountedRules: countedRules(ri)}
	if len(ri.found.RuleKeys) > 0 && !ri.facts.FromOwnAddress() {
		inspected.Parameters = ev.inspection.Parameters()
	}
	if hard_limits.HasBody(r) {
		inspected.Body = ev.inspection.Body
	}
	return !g.answered(w, r, ri, ri.watched.AnswerInspected(r, inspected))
}

// handover gives the body to the backend, closes the inspection before the
// backend answers and forwards the request. The body leaves the inspection
// first and stays counted until the request ended (ADR-0003).
func (g *Gate) handover(w http.ResponseWriter, r *http.Request, next http.Handler, ri *reqInfo, ev *requestEval) {
	// The transaction of the rules holds every transformed argument value of the
	// evaluation (Coraza's per-phase cache, tens of MiB for a request with
	// many arguments) and a text body as a string. Close it before the backend
	// answers, so a slow backend does not keep that memory alive.
	var wb *waitingBody
	n := ev.inspection.BodyBytes()
	body, err := ev.inspection.Body()
	if err == nil && body != nil {
		wb, err = newWaitingBody(body, n)
	}
	if err != nil {
		// The copy failed on our disk: the client is not at fault.
		ri.limit, ri.quiet = hard_limits.ErrBodyBusy, true
		g.block(w, r, ri)
		return
	}
	if wb != nil {
		defer g.bodies.wait(ri.facts.Client, n, g.Metrics).end()
		orig := r.Body
		r.Body = struct {
			io.Reader
			io.Closer
		}{wb, orig}
	}
	ev.handedOver = true
	ev.close()
	defer func() {
		wb.remove()
		ev.guard.release()
	}()
	g.forward(r, next, ri)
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

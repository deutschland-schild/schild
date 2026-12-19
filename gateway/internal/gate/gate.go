// Package gate is the request path of `schild run`: client attribution,
// allowlist, hard limits, the timed WAF phases, the decision, the block page
// and the local bookkeeping (events, counters, incidents).
//
// Guarantees (MVP-02):
//   - A request that could not be inspected never reaches the backend: body
//     and parse limits are rejected, and a WAF evaluation that exceeds
//     eval_timeout_ms is answered with 503 (never passed) and cancelled.
//   - WAF work is bounded: a fixed number of evaluation slots (EvalLimits);
//     without a free slot within a short wait the answer is 503.
//   - Storage is never in the request path: events and incidents are handed
//     to background goroutines with non-blocking sends.
//   - The WAF instance is read once per request (atomic pointer), so a rule
//     swap never affects a request in flight.
package gate

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/corazawaf/coraza/v3/types"

	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/decide"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/geo"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/waf"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// New returns a gate. Call Run to start the incident writer.
func New(s Settings) *Gate {
	g := &Gate{Now: time.Now, incidents: make(chan *store.Incident, 4096), flushes: make(chan chan struct{}), Exceptions: NewExceptions(),
		agg: newAggregator(storage.MaxOpenAggregates)}
	g.sessionKey = make([]byte, 32)
	_, _ = rand.Read(g.sessionKey)
	g.SetSettings(s)
	g.SetEvalLimits(EvalLimits{})
	return g
}

// SetSettings swaps the runtime settings.
func (g *Gate) SetSettings(s Settings) {
	if s.EvalTimeout <= 0 {
		s.EvalTimeout = time.Second
	}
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

// SetReady marks the gate ready (after the first WAF instance exists).
func (g *Gate) SetReady(v bool) { g.ready.Store(v) }

// Ready reports readiness.
func (g *Gate) Ready() bool {
	if !(g.ready.Load() && g.Engine != nil && g.Engine.Current() != nil) {
		return false
	}
	if f := g.InService; f != nil {
		return f()
	}
	return true
}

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
// allowlist level that skips the WAF), evaluate (the two timed WAF phases),
// decideRequest (the rule decision and stop policies) and handover (the body
// hand-over and forwarding). A stage that ends the request writes the answer
// itself.
func (g *Gate) serve(w http.ResponseWriter, r *http.Request, next http.Handler, st *Recheck, website string) {
	if f := g.Leaving; f != nil && f() {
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
	// the memory of a waiting request does not depend on who sent it (D45).
	if !g.admitRequest(w, r, ri, set) {
		return
	}
	defer ri.endRequest()
	if g.allowBypass(r, ri, next) {
		return
	}
	var ev requestEval
	// Closing removes the temp files of the body, so its held bytes end here,
	// also when a background goroutine closes after a timeout. Ownership of
	// ev passes to the timed WAF phases (wafPhases) and to handover, which
	// close the transaction themselves and set owned false; this defer only
	// closes a phase that did not take ownership.
	defer func() {
		if ev.owned {
			_ = ev.tx.Close()
			ev.guard.release()
		}
	}()
	if !g.evaluate(w, r, ri, set, &ev) {
		return
	}
	if !g.decideRequest(w, r, ri, &ev) {
		return
	}
	g.handover(w, r, next, ri, &ev)
}

// allowBypass forwards a request whose allowlist level skips the WAF
// (allowlist.BypassWAF): it is answered as passed without any inspection.
func (g *Gate) allowBypass(r *http.Request, ri *reqInfo, next http.Handler) bool {
	if ri.allow != allowlist.BypassWAF {
		return false
	}
	ri.decision = decide.Output{Outcome: decide.Passed}
	g.forward(r, next, ri)
	return true
}

// requestEval is the state of one evaluation: the transaction of the request
// and the body it read. It lives only between evaluate and handover.
type requestEval struct {
	tx        types.Transaction
	owned     bool // closed by defer after a failed phase, at the latest
	guard     *bodyGuard
	body      io.Reader // what the rules read as body; nil without one
	bodyBytes int64
}

// start creates the request info, wraps the writer and the body, and
// attributes the client: address, optional trusted-proxy request id,
// geolocation and allowlist.
func (g *Gate) start(w http.ResponseWriter, r *http.Request, set *Settings, st *Recheck, website string) *reqInfo {
	ri := &reqInfo{start: g.Now(), eventID: msg.NewID(), mode: set.Mode}
	if website != "" {
		ri.site, ri.siteKnown = website, true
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
	ri.client = set.Resolver.Resolve(r)
	g.Proxies.Note(ri.start, ri.client.Ignored)
	ri.requestID = ri.eventID
	// A trusted front proxy's request id joins the local event to the proxy's
	// logs (and the test lab's ground truth). Local only.
	if v := r.Header.Get("X-Request-Id"); v != "" && requestIDRe.MatchString(v) && ri.client.Peer.IsValid() && set.Resolver.Trusted(ri.client.Peer) {
		ri.requestID = v
	}
	if g.Geo != nil {
		ri.geo = g.Geo.Lookup(ri.client.IP)
	} else {
		ri.geo = geo.Unknown
	}
	if g.Allow != nil {
		ri.allow, _, _ = g.Allow.MatchFor(ri.client.IP, g.reqSite(r, ri), ri.start)
	}
	return ri
}

// guardStop runs the stages that stop a request before any WAF work: the
// access lock, the browser verification endpoints, named crawlers, the
// website-scoped manual block, the behaviour scenarios and browser
// verification. It reports whether the request was answered here.
func (g *Gate) guardStop(w http.ResponseWriter, r *http.Request, ri *reqInfo) bool {
	// The access lock comes before everything that could pass a request on
	// (D56): nothing of a locked website reaches the app without a way in.
	if g.Access != nil && g.accessStop(w, r, ri) {
		return true
	}
	// Browser verification endpoints ({prefix}verify and {prefix}continue).
	if g.HumanCheck != nil && g.humanCheckEndpoint(w, r, ri) {
		return true
	}
	// Crawlers that name themselves, before any work for them (D57).
	if g.Crawlers != nil && g.crawlerStop(w, r, ri) {
		return true
	}
	// Manual block scoped to this website (MVP-34 §6-7, MVP-35). Own IPs of
	// the operator or of this website (ri.allow != "") take precedence.
	if g.SiteBlocks != nil && ri.allow == "" && ri.client.IP.IsValid() {
		if blk, ok := g.SiteBlocks.Match(g.reqSite(r, ri), ri.client.IP, ri.start); ok {
			g.siteBlockStop(w, r, ri, blk)
			return true
		}
	}
	var bv behaviour.Verdict
	if g.Behaviour != nil && ri.client.IP.IsValid() {
		ri.breq = g.behaviourRequest(r, ri)
		bv = g.Behaviour.Check(ri.breq)
		if bv.Block || bv.RateLimited {
			g.behaviourStop(w, r, ri, bv)
			return true
		}
		ri.wouldRL = bv.WouldRateLimit
	}
	// Browser verification ("Kurze Prüfung") and Under Attack (MVP-12 v1_cut).
	if g.HumanCheck != nil && g.humanCheckStop(w, r, ri, bv) {
		return true
	}
	return false
}

// evaluate runs the two timed WAF phases and the rule evaluation of the
// request, and maps every limit to its answer. It reports whether the request
// was evaluated and may go on; every refusal has been written, and the
// transaction is closed here at the latest.
func (g *Gate) evaluate(w http.ResponseWriter, r *http.Request, ri *reqInfo, set *Settings, ev *requestEval) bool {
	inst := g.Engine.Current()
	if inst == nil {
		// No WAF yet (startup): fail closed, never pass uninspected.
		ri.limit = waf.ErrTimeout
		ri.notReady = true
		g.block(w, r, ri)
		return false
	}
	if waf.HasBody(r) {
		// Admission comes before any WAF work, so a refused client costs no
		// transaction (D41). The count ends with the read, at the latest here.
		if !g.admitBody(w, r, ri, set) {
			return false
		}
		defer ri.endRead()
	}
	ri.evaluated = true
	if err := waf.Precheck(r, set.Limits); err != nil {
		ri.limit, _ = waf.IsLimit(err)
		g.block(w, r, ri)
		return false
	}
	return g.wafPhases(w, r, ri, inst, set, ev)
}

// wafPhases opens the transaction, runs the header phase and the body phase
// on the bounded slots (EvalLimits, fail-closed on timeout or limit) and
// decides what the matched repositories do (applyRules). After a successful
// body phase the transaction and the guard belong to the caller (handover).
func (g *Gate) wafPhases(w http.ResponseWriter, r *http.Request, ri *reqInfo, inst *waf.Instance, set *Settings, ev *requestEval) bool {
	tx, cancel := inst.NewTransaction()
	*ev = requestEval{tx: tx, owned: true}
	// Closing removes the temp files of the body, so its held bytes end here,
	// also when a background goroutine closes after a timeout.
	closeTx := func() {
		_ = tx.Close()
		ev.guard.release()
	}
	ipStr := ""
	if ri.client.IP.IsValid() {
		ipStr = ri.client.IP.String()
	}
	pool := g.evals.Load()
	shape := Shape{QueryArgs: waf.QueryArgs(r.URL.RawQuery), QueryBytes: len(r.URL.RawQuery), TargetBytes: waf.TargetBytes(r) + len(r.Host), Cookies: waf.CookieCount(r)}
	cost := g.cost(pool.lim, shape, ri)
	t0 := time.Now()
	res := g.runEval(cost, set.EvalTimeout, cancel, func() {
		if g.TestHook != nil {
			g.TestHook("headers")
		}
		waf.ProcessHeaders(tx, r, ipStr, ri.client.Port)
	}, closeTx)
	ri.wafTime = time.Since(t0)
	if res != evalDone {
		g.evalFailed(w, r, ri, res, &ev.owned)
		return false
	}
	// The body is read outside the evaluation budget and without a slot, but
	// under the admission and held bytes of D41, within the hard size limit:
	// an over-limit body is rejected while it streams in (declared sizes
	// already in Precheck), before phase 2 ever runs. How long the read lasts
	// is bounded by the server: read_body in the Caddyfile of ingress mode,
	// the read timeout in proxy mode. Coraza keeps up to 128 KiB in memory and
	// spills the rest to a temporary file.
	info, err := g.readBody(w, r, ri, tx, set, ev)
	if err != nil {
		return false
	}
	var mrs []types.MatchedRule
	t1 := time.Now()
	// Phase 2 gets what is left of eval_timeout after phase 1, plus the
	// allowance for a text body; expensive requests take a heavy slot.
	shape.Body = info
	cost = g.cost(pool.lim, shape, ri)
	res = g.runEval(cost, bodyBudget(pool.lim, set.EvalTimeout, shape)-ri.wafTime, cancel, func() {
		if g.TestHook != nil {
			g.TestHook("body")
		}
		_, _ = tx.ProcessRequestBody()
		mrs = tx.MatchedRules()
		if g.TestHook != nil {
			g.TestHook("body-done")
		}
	}, closeTx)
	ri.wafTime += time.Since(t1)
	if res != evalDone {
		g.evalFailed(w, r, ri, res, &ev.owned)
		return false
	}
	ri.analysis = inst.Analyze(mrs)
	g.applyRules(r, ri, set)
	if ri.analysis.BodyError {
		ri.limit = waf.ErrBodyUnparseable
		g.block(w, r, ri)
		return false
	}
	if ri.analysis.ArgsLimit {
		// Coraza >= 3.8 drops arguments beyond SecArgumentsLimit, so the
		// tail of the request was never inspected (M1, K3).
		ri.limit = waf.ErrTooManyArgs
		g.block(w, r, ri)
		return false
	}
	return true
}

// readBody reads the request body through the D41 guard, within the hard
// size limit and under the admission. It returns the BodyInfo of phase 2, or
// the reason the body was refused (the answer is written here).
func (g *Gate) readBody(w http.ResponseWriter, r *http.Request, ri *reqInfo, tx types.Transaction, set *Settings, ev *requestEval) (waf.BodyInfo, error) {
	orig := r.Body
	if waf.HasBody(r) {
		ev.guard = g.newBodyGuard(r, ri, set)
		r.Body = ev.guard
	}
	body, info, err := waf.ReadBodyInfo(tx, r, set.Limits)
	ev.body, ev.bodyBytes = body, info.Bytes
	if ev.guard != nil {
		ev.guard.finish()
		r.Body = orig
	}
	ri.endRead()
	if err != nil {
		ri.limit = ev.guard.verdict(r, err)
		if ri.limit == waf.ErrClientGone {
			g.clientGone(w, r, ri)
			return info, err
		}
		ri.quiet = ri.limit == waf.ErrBodyBusy
		g.block(w, r, ri)
		return info, err
	}
	return info, nil
}

// decideRequest computes the decision of an evaluated request and answers it
// when the request is stopped: a block, a shape block or an account slowdown.
// It reports whether the request may be forwarded.
func (g *Gate) decideRequest(w http.ResponseWriter, r *http.Request, ri *reqInfo, ev *requestEval) bool {
	ri.decision = decide.Decide(decide.Input{Allow: ri.allow, Hits: ri.hits, AnyMatch: len(ri.analysis.Matches) > 0})
	if len(ri.analysis.Matches) > 0 && ri.allow == "" {
		ri.params = paramNames(r, ev.tx)
	}
	if ri.decision.Outcome == decide.Blocked {
		g.block(w, r, ri)
		return false
	}
	if ri.breq == nil {
		return true
	}
	// MVP-18 shape_block: a malicious request shape seen from many
	// senders is stopped for any sender while its wave runs.
	if rules := wafRuleIDs(ri); len(rules) > 0 && ri.allow == "" {
		ri.shapeRules = sortedUnique(rules)
		ri.shape = requestShapeSig(r, ri.params, ri.shapeRules)
		if inc, ok := g.Behaviour.ShapeBlocked(ri.shape, ri.start); ok {
			g.shapeStop(w, r, ri, inc)
			return false
		}
	}
	form := func() behaviour.Form { return loginForm(r, ev.tx) }
	if fields := g.Behaviour.ResolveLogin(ri.breq, form); len(fields) > 0 {
		ri.userHash, ri.hasUser = loginUserHash(r, ev.tx, fields)
		if ri.hasUser && ri.allow == "" {
			// MVP-18 account_slowdown: an attacked account waits, never locks.
			if v := g.Behaviour.AccountWait(ri.breq, ri.userHash); v.RateLimited {
				g.behaviourStop(w, r, ri, v)
				return false
			}
		}
	}
	return true
}

// handover gives the body to the backend, closes the transaction before the
// backend answers and forwards the request. The body leaves the transaction
// first and stays counted until the request ended (D44).
func (g *Gate) handover(w http.ResponseWriter, r *http.Request, next http.Handler, ri *reqInfo, ev *requestEval) {
	// The transaction holds every transformed argument value of the
	// evaluation (Coraza's per-phase cache, tens of MiB for a request with
	// many arguments) and a text body as a string. Close it before the backend
	// answers, so a slow backend does not keep that memory alive. The body
	// leaves it first and stays counted until the request ended (D44).
	var wb *waitingBody
	if ev.body != nil {
		var err error
		if wb, err = newWaitingBody(ev.body, ev.bodyBytes); err != nil {
			// The copy failed on our disk: the client is not at fault.
			ri.limit, ri.quiet = waf.ErrBodyBusy, true
			g.block(w, r, ri)
			return
		}
		defer g.bodies.wait(ri.client.IP, ev.bodyBytes, g.Metrics).end()
		orig := r.Body
		r.Body = struct {
			io.Reader
			io.Closer
		}{wb, orig}
	}
	ev.owned = false
	_ = ev.tx.Close()
	ev.guard.settle(ev.bodyBytes)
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

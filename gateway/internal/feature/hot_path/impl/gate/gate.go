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
	"github.com/deutschland-schild/schild/gateway/internal/core/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// New returns a gate. Call Run to start the incident writer.
func New(s Settings) *Gate {
	g := &Gate{Now: time.Now, incidents: make(chan *store.Incident, 4096), flushes: make(chan chan struct{}), Exceptions: released_clients.NewReleasedClients(),
		agg: newAggregator(storage.MaxOpenAggregates)}
	g.UseModules(NoModules())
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

// Loaded reports whether the gate can inspect requests: it has a WAF
// instance, or the operator wants no rules.
func (g *Gate) Loaded() bool {
	if !g.ready.Load() {
		return false
	}
	if m := g.mods.Load().WAF; m != nil {
		return m.Instance() != nil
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
// allowlist level that skips the WAF), evaluate (the two timed WAF phases),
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
// (decide.AllowBypassWAF): it is answered as passed without any inspection.
func (g *Gate) allowBypass(r *http.Request, ri *reqInfo, next http.Handler) bool {
	if ri.facts.Allowlist.Level != decide.AllowBypassWAF {
		return false
	}
	ri.decision = decide.Output{Outcome: decide.Passed}
	g.forward(r, next, ri)
	return true
}

// requestEval is the state of one evaluation: the transaction of the request
// and the body it read. It lives only between evaluate and handover.
type requestEval struct {
	tx        bodyStore
	owned     bool // closed by defer after a failed phase, at the latest
	guard     *bodyGuard
	body      io.Reader // what the rules read as body; nil without one
	bodyBytes int64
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

// evaluate runs the two timed WAF phases and the rule evaluation of the
// request, and maps every limit to its answer. It reports whether the request
// was evaluated and may go on; every refusal has been written, and the
// transaction is closed here at the latest.
func (g *Gate) evaluate(w http.ResponseWriter, r *http.Request, ri *reqInfo, set *Settings, ev *requestEval) bool {
	var inst waf.Instance
	if ri.mods.WAF != nil {
		inst = ri.mods.WAF.Instance()
	}
	if inst == nil && (ri.mods.WAF != nil || !g.rulesOff()) {
		// No WAF yet (startup): fail closed, never pass uninspected.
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
	ri.evaluated = inst != nil
	if err := hard_limits.Precheck(r, set.Limits); err != nil {
		ri.limit, _ = hard_limits.IsLimit(err)
		g.block(w, r, ri)
		return false
	}
	if inst == nil {
		return g.withoutRules(w, r, ri, set, ev)
	}
	return g.wafPhases(w, r, ri, inst, set, ev)
}

// wafPhases opens the transaction, runs the header phase and the body phase
// on the bounded slots (EvalLimits, fail-closed on timeout or limit) and
// decides what the matched repositories do (applyRules). After a successful
// body phase the transaction and the guard belong to the caller (handover).
func (g *Gate) wafPhases(w http.ResponseWriter, r *http.Request, ri *reqInfo, inst waf.Instance, set *Settings, ev *requestEval) bool {
	tx, cancel := inst.NewTransaction()
	*ev = requestEval{tx: tx, owned: true}
	// Closing removes the temp files of the body, so its held bytes end here,
	// also when a background goroutine closes after a timeout.
	closeTx := func() {
		_ = tx.Close()
		ev.guard.release()
	}
	ipStr := ""
	if ri.facts.Client.IsValid() {
		ipStr = ri.facts.Client.String()
	}
	pool := g.evals.Load()
	shape := Shape{QueryArgs: hard_limits.QueryArgs(r.URL.RawQuery), QueryBytes: len(r.URL.RawQuery), TargetBytes: hard_limits.TargetBytes(r) + len(r.Host), Cookies: hard_limits.CookieCount(r)}
	cost := g.cost(pool.lim, shape, ri)
	t0 := time.Now()
	res := g.runEval(cost, set.EvalTimeout, cancel, func() {
		if g.TestHook != nil {
			g.TestHook("headers")
		}
		for_hot_path.ProcessHeaders(tx, r, ipStr, ri.facts.ClientPort)
	}, closeTx)
	ri.wafTime = time.Since(t0)
	if res != evalDone {
		g.evalFailed(w, r, ri, res, &ev.owned)
		return false
	}
	// The body is read outside the evaluation budget and without a slot, but
	// under the admission and held bytes of ADR-0003, within the hard size limit:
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
	g.applyRules(ri, set)
	if ri.analysis.BodyError {
		ri.limit = hard_limits.ErrBodyUnparseable
		g.block(w, r, ri)
		return false
	}
	if ri.analysis.ArgsLimit {
		// Coraza >= 3.8 drops arguments beyond SecArgumentsLimit, so the
		// tail of the request was never inspected (M1, K3).
		ri.limit = hard_limits.ErrTooManyArgs
		g.block(w, r, ri)
		return false
	}
	return true
}

// readBody reads the request body through the ADR-0003 guard, within the hard
// size limit and under the admission. It returns the BodyInfo of phase 2, or
// the reason the body was refused (the answer is written here). tx is nil
// without rules (withoutRules).
func (g *Gate) readBody(w http.ResponseWriter, r *http.Request, ri *reqInfo, tx types.Transaction, set *Settings, ev *requestEval) (for_hot_path.BodyInfo, error) {
	orig := r.Body
	if hard_limits.HasBody(r) {
		ev.guard = g.newBodyGuard(r, ri, set)
		r.Body = ev.guard
	}
	var (
		body io.Reader
		info for_hot_path.BodyInfo
		err  error
	)
	if tx != nil {
		body, info, err = for_hot_path.ReadBodyInfo(tx, r, set.Limits)
	} else {
		body, info.Bytes, err = ev.tx.(*plainBody).read(r, set.Limits)
	}
	ev.body, ev.bodyBytes = body, info.Bytes
	if ev.guard != nil {
		ev.guard.finish()
		r.Body = orig
	}
	ri.endRead()
	if err != nil {
		ri.limit = ev.guard.verdict(r, err)
		if ri.limit == hard_limits.ErrClientGone {
			g.clientGone(w, r, ri)
			return info, err
		}
		ri.quiet = ri.limit == hard_limits.ErrBodyBusy
		g.block(w, r, ri)
		return info, err
	}
	return info, nil
}

// decideRequest computes the decision of an evaluated request and answers it
// when the request is stopped: a block, a shape block or an account slowdown.
// It reports whether the request may be forwarded.
func (g *Gate) decideRequest(w http.ResponseWriter, r *http.Request, ri *reqInfo, ev *requestEval) bool {
	ri.decision = decide.Decide(decide.Input{Allow: ri.facts.Allowlist.Level, Hits: ri.hits, AnyMatch: len(ri.analysis.Matches) > 0})
	if len(ri.analysis.Matches) > 0 && !ri.facts.FromOwnAddress() {
		ri.params = paramNames(r, ev.tx)
	}
	if ri.decision.Outcome == decide.Blocked {
		g.block(w, r, ri)
		return false
	}
	if ri.watched == nil {
		return true
	}
	inspected := hot_path.InspectedRequest{CountedRules: wafRuleIDs(ri), Parameters: ri.params}
	if hard_limits.HasBody(r) {
		inspected.Body = ev.tx.RequestBodyReader
	}
	return !g.answered(w, r, ri, ri.watched.AnswerInspected(r, inspected))
}

// handover gives the body to the backend, closes the transaction before the
// backend answers and forwards the request. The body leaves the transaction
// first and stays counted until the request ended (ADR-0003).
func (g *Gate) handover(w http.ResponseWriter, r *http.Request, next http.Handler, ri *reqInfo, ev *requestEval) {
	// The transaction holds every transformed argument value of the
	// evaluation (Coraza's per-phase cache, tens of MiB for a request with
	// many arguments) and a text body as a string. Close it before the backend
	// answers, so a slow backend does not keep that memory alive. The body
	// leaves it first and stays counted until the request ended (ADR-0003).
	var wb *waitingBody
	if ev.body != nil {
		var err error
		if wb, err = newWaitingBody(ev.body, ev.bodyBytes); err != nil {
			// The copy failed on our disk: the client is not at fault.
			ri.limit, ri.quiet = hard_limits.ErrBodyBusy, true
			g.block(w, r, ri)
			return
		}
		defer g.bodies.wait(ri.facts.Client, ev.bodyBytes, g.Metrics).end()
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

// This file holds the response path and local bookkeeping: forwarding, the
// block page, the complete record, the incidents and the events of a finished
// request.

package gate

import (
	"math"
	mrand "math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/events"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

func (g *Gate) forward(r *http.Request, next http.Handler, state *requestState) {
	sw := &state.sw
	dropTunnelUpgrades(r.Header)
	t0 := time.Now()
	sw.forwarding = true
	if stream := g.followStream(r, state); stream != nil {
		defer state.recheck.leaveStream()
		defer stream.end()
	}
	next.ServeHTTP(sw, r)
	state.upstreamDur = time.Since(t0)
	state.status = sw.status
	state.forwarded = true
	g.finish(r, state)
}

func (g *Gate) block(w http.ResponseWriter, r *http.Request, state *requestState) {
	g.countAbort(state)
	if g.overload(w, r, state) {
		return
	}
	if !state.quiet {
		g.drawIncident(state)
	}
	status := 403
	if state.limit != nil {
		status = state.limit.Status
		state.decision = decide.Output{Outcome: decide.Blocked, Status: status, Sources: []string{"limit:" + state.limit.Code}}
		if g.Metrics != nil {
			g.Metrics.HardLimits.WithLabelValues(state.limit.Code).Inc()
		}
	} else if state.decision.Status != 0 {
		status = state.decision.Status
	}
	state.status = status
	g.drain(w, r, state)
	blockpage.Write(w, r, status, state.incident, state.facts.Start)
	g.finish(r, state)
}

// requestIDRe is the events.schema.json request_id format.
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

var protocols = map[string]string{"HTTP/1.0": "http/1.0", "HTTP/1.1": "http/1.1", "HTTP/2.0": "h2", "HTTP/3.0": "h3"}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

// finish ends one evaluation and records the request (complete), once
// every evaluation of it is done (Recheck).
func (g *Gate) finish(r *http.Request, state *requestState) {
	if state.closeNow {
		closeRefused(&state.sw)
	}
	state.end = g.Now()
	state.timed = timedOf(state)
	state.crawlerOnly = crawlerOutcome(state)
	if state.recheck != nil {
		g.finishChecked(state, r)
		return
	}
	g.complete(r, state)
}

// complete records one request: counters, monitoring, metrics, behaviour,
// incident and event. r is the request as schild inspected it.
func (g *Gate) complete(r *http.Request, state *requestState) {
	now := state.end
	dur := now.Sub(state.facts.Start)
	set := g.settings.Load()
	outcome := state.decision.Outcome
	if state.limit == hard_limits.ErrClientGone {
		// Nobody blocked this request: the client left or stalled (ADR-0003).
		outcome = bodylimit.OutcomeClientGone
	}
	g.countOutcome(state, outcome, now)
	if g.Summary != nil {
		g.Summary(outcome, state.facts.Geo.Country, now)
	}
	// Whether an event is written is decided here, before the monitor
	// records the request, so the request ring (FEAT-11) can carry the event
	// id. Requests stopped by a running behaviour block or a rate limit are
	// sampled like unremarkable ones: the hit itself is its own event, and a
	// flood from a blocked address must not flood the event store.
	emitted := g.eventEmitted(state, outcome, now, set)
	if state.mods.Monitoring != nil {
		g.record(r, state, dur, emitted)
	}
	if g.Metrics != nil {
		g.Metrics.Requests.WithLabelValues(outcome).Inc()
		if state.evaluated {
			g.Metrics.WAFSeconds.Observe(state.wafTime.Seconds())
		}
	}
	g.tellFinished(state, dur)
	ruleIDs := state.found.RuleKeys
	if state.decision.Outcome == decide.Blocked && !state.stopped && !state.waiting && !state.quiet && !state.joined && g.Events != nil {
		g.writeIncident(state, ruleIDs, r.Host)
	}
	if !emitted {
		return
	}
	g.emit(r, state, ruleIDs, now, dur)
}

// tellFinished calls everybody who listens to the end of a request. TEMPORARY: it fills
// only what they read, until the events and the monitoring listen too (RFC-0174).
func (g *Gate) tellFinished(state *requestState, dur time.Duration) {
	finished := hot_path.FinishedRequest{Facts: state.facts, Status: state.status, Duration: dur, Forwarded: state.forwarded,
		WAFInspected: state.evaluated, WAFDuration: state.wafTime, WAFRuleKeys: state.found.RuleKeys, WAFCountedRules: countedRules(state)}
	if state.forwarded {
		finished.ResponseHeader = state.sw.Header()
	}
	if state.watched != nil && !state.stopped {
		state.watched.Finished(finished)
	}
	for _, stage := range state.mods.Finished {
		stage.Finished(finished)
	}
}

// eventEmitted decides whether this request writes an event (and whether it
// counts as sampled), before the monitor records it.
func (g *Gate) eventEmitted(state *requestState, outcome string, now time.Time, set *Settings) bool {
	if g.Events == nil {
		return false
	}
	// A would_block of the crawler policy alone is sampled too (FEAT-07):
	// a crawler must not fill the event store.
	interesting := !state.stopped && !state.waiting && !state.quiet && (outcome != decide.Passed && !state.crawlerOnly || state.facts.FromOwnAddress() || len(state.found.RuleKeys) > 0)
	// A client that left leaves no event at all (ADR-0003).
	emitted := state.limit != hard_limits.ErrClientGone && (interesting || g.sample(now, set))
	state.sampled = emitted && !interesting
	return emitted
}

// countedRules are the rules of this request that a client may hit only so often
// (waf_repeat): none for a request that a limit refused.
func countedRules(state *requestState) []int {
	if state.limit != nil {
		return nil
	}
	return state.found.CountedRules
}

func (g *Gate) sample(now time.Time, set *Settings) bool {
	sec := now.Unix()
	g.rate.mu.Lock()
	if g.rate.second != sec {
		g.rate.second, g.rate.n = sec, 0
	}
	g.rate.n++
	n := g.rate.n
	g.rate.mu.Unlock()
	if n <= set.EventsPerSecond {
		return true
	}
	return mrand.Float64() < set.SampleRate
}

func (g *Gate) writeIncident(state *requestState, ruleIDs []string, host string) {
	reason := ""
	sources := state.decision.Sources
	if state.limit != nil {
		reason = "limit " + state.limit.Code
	} else {
		reason = state.found.TopMessage
		if ids := state.found.BlockingRules; len(ids) > 0 {
			reason = strings.Join(ids, ", ") + " " + reason
		}
	}
	if len(reason) > 300 {
		reason = reason[:300]
	}
	ip := ""
	if state.facts.Client.IsValid() {
		ip = state.facts.Client.String()
	}
	g.Events.QueueIncident(&stored_events.Incident{Incident: state.incident, EventID: state.facts.EventID, Time: state.facts.Start.UTC(), IP: ip, Status: "blocked",
		Reason: redact.Text(reason), Sources: sources, Host: host}, state.incidentKey)
}

// maxEventRules is what the schema of the events allows.
const maxEventRules = 128

func (g *Gate) emit(r *http.Request, state *requestState, ruleIDs []string, now time.Time, dur time.Duration) {
	ip := ""
	if state.facts.Client.IsValid() {
		ip = state.facts.Client.String()
	}
	method := strings.ToUpper(r.Method)
	if !methodRe.MatchString(method) {
		method = "OTHER"
	}
	host := r.Host
	if len(host) > 253 {
		host = host[:253]
	}
	path := redact.Path(r.URL.EscapedPath())
	ua := redact.UserAgent(r.UserAgent())
	session := g.session(state.facts.Client, r.UserAgent(), state.facts.Start)
	data := events.Request{
		RequestID: state.facts.RequestID, Incident: state.incident,
		Client: events.Client{IP: ip, Port: state.facts.ClientPort, Attribution: state.facts.ClientAttribution, Allowlisted: state.facts.FromOwnAddress(),
			Geo: events.Geo{Country: state.facts.Geo.Country, City: trim(state.facts.Geo.City, 128), ASN: state.facts.Geo.ASN, ASOrg: trim(state.facts.Geo.ASOrg, 256), NetClass: state.facts.Geo.NetClass}},
		Method: method, Host: host, Path: path, Query: redact.Query(r.URL.RawQuery), Protocol: protocols[r.Proto],
		Status: state.status, UserAgent: ua, SessionID: session, Rules: []events.MatchedRule{}, Score: state.found.Score, Outcome: state.decision.Outcome, Mode: state.facts.Mode,
		DurationMS: round3(float64(dur) / float64(time.Millisecond)), WAFMS: round3(float64(state.wafTime) / float64(time.Millisecond)),
		Sampled: state.sampled,
	}
	if state.facts.ClientPort <= 0 || state.facts.ClientAttribution != clientip.TCPPeer {
		data.Client.Port = 0
	}
	if data.Status < 100 || data.Status > 599 {
		data.Status = 502
	}
	if state.decision.Outcome == decide.WouldBlock {
		data.WouldBlockReason = state.decision.WouldBlockReason
	}
	if n := min(len(state.found.Rules), maxEventRules); n > 0 {
		data.Rules = state.found.Rules[:n]
	}
	typ := events.RequestEvaluated
	if state.decision.Outcome == decide.Blocked && state.incident != "" {
		typ = events.RequestBlocked
	}
	summary := ""
	if state.limit != nil {
		summary = "hard limit " + state.limit.Code
	}
	var body any = data
	if len(state.checkedPaths) > 0 {
		body = event_log.RequestData{Request: data, CheckedPaths: state.checkedPaths}
	}
	g.Events.EmitWithID(state.facts.EventID, typ, state.facts.Start, body, event_log.Index{
		IP: ip, Country: state.facts.Geo.Country, ASN: state.facts.Geo.ASN, Method: method, Host: host, Path: path, Status: data.Status, Score: data.Score,
		Outcome: state.decision.Outcome, Rules: ruleIDs, Incident: state.incident, Session: session, UA: ua, Summary: summary,
	})
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func round3(v float64) float64 {
	if v < 0 || math.IsNaN(v) {
		return 0
	}
	return math.Round(v*1000) / 1000
}

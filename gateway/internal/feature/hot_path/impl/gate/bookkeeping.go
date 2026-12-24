// This file holds the response path and local bookkeeping: forwarding, the
// block page, the complete record, the incidents and the events of a finished
// request.

package gate

import (
	"math"
	mrand "math/rand/v2"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

func (g *Gate) forward(r *http.Request, next http.Handler, ri *reqInfo) {
	sw := &ri.sw
	dropTunnelUpgrades(r.Header)
	t0 := time.Now()
	sw.forwarding = true
	next.ServeHTTP(sw, r)
	ri.upstreamDur = time.Since(t0)
	ri.status = sw.status
	ri.forwarded = true
	g.finish(r, ri)
}

func (g *Gate) block(w http.ResponseWriter, r *http.Request, ri *reqInfo) {
	g.countAbort(ri)
	if g.overload(w, r, ri) {
		return
	}
	if !ri.quiet {
		g.drawIncident(ri)
	}
	status := 403
	if ri.limit != nil {
		status = ri.limit.Status
		ri.decision = decide.Output{Outcome: decide.Blocked, Status: status, Sources: []string{"limit:" + ri.limit.Code}}
		if g.Metrics != nil {
			g.Metrics.HardLimits.WithLabelValues(ri.limit.Code).Inc()
		}
	} else if ri.decision.Status != 0 {
		status = ri.decision.Status
	}
	ri.status = status
	g.drain(w, r, ri)
	blockpage.Write(w, r, status, ri.incident, ri.facts.Start)
	g.finish(r, ri)
}

// requestIDRe is the events.schema.json request_id format.
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

var protocols = map[string]string{"HTTP/1.0": "http/1.0", "HTTP/1.1": "http/1.1", "HTTP/2.0": "h2", "HTTP/3.0": "h3"}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

// finish ends one evaluation and records the request (complete), once
// every evaluation of it is done (Recheck).
func (g *Gate) finish(r *http.Request, ri *reqInfo) {
	if ri.closeNow {
		closeRefused(&ri.sw)
	}
	ri.end = g.Now()
	ri.timed = timedOf(ri)
	ri.crawlerOnly = crawlerOutcome(ri)
	if ri.recheck != nil {
		g.finishChecked(ri, r)
		return
	}
	g.complete(r, ri)
}

// complete records one request: counters, monitoring, metrics, behaviour,
// incident and event. r is the request as schild inspected it.
func (g *Gate) complete(r *http.Request, ri *reqInfo) {
	now := ri.end
	dur := now.Sub(ri.facts.Start)
	set := g.settings.Load()
	outcome := ri.decision.Outcome
	if ri.limit == hard_limits.ErrClientGone {
		// Nobody blocked this request: the client left or stalled (ADR-0003).
		outcome = bodylimit.OutcomeClientGone
	}
	g.countOutcome(ri, outcome, now)
	if g.Summary != nil {
		g.Summary(outcome, ri.facts.Geo.Country, now)
	}
	// Whether an event is written is decided here, before the monitor
	// records the request, so the request ring (FEAT-11) can carry the event
	// id. Requests stopped by a running behaviour block or a rate limit are
	// sampled like unremarkable ones: the hit itself is its own event, and a
	// flood from a blocked address must not flood the event store.
	emitted := g.eventEmitted(ri, outcome, now, set)
	if ri.mods.Monitoring != nil {
		g.record(r, ri, dur, emitted)
	}
	if g.Metrics != nil {
		g.Metrics.Requests.WithLabelValues(outcome).Inc()
		if ri.evaluated {
			g.Metrics.WAFSeconds.Observe(ri.wafTime.Seconds())
		}
	}
	ruleIDs := g.countRules(ri, now)
	if ri.watched != nil && !ri.stopped {
		// Only what the behaviour reads.
		finished := hot_path.FinishedRequest{Facts: ri.facts, Status: ri.status, Duration: dur, Forwarded: ri.forwarded, WAFCountedRules: wafRuleIDs(ri)}
		if ri.forwarded {
			finished.ResponseHeader = ri.sw.Header()
		}
		ri.watched.Finished(finished)
	}
	if ri.decision.Outcome == decide.Blocked && !ri.stopped && !ri.waiting && !ri.quiet && !ri.joined {
		g.writeIncident(ri, ruleIDs, r.Host)
	}
	if !emitted {
		return
	}
	g.emit(r, ri, ruleIDs, now, dur)
}

// countOutcome adds the request, its evaluation and its outcome to the
// counters of the dashboard.
func (g *Gate) countOutcome(ri *reqInfo, outcome string, now time.Time) {
	c := g.Counters
	if c == nil {
		return
	}
	c.Rolling.Add(stats.Requests, 1, now)
	if ri.evaluated {
		c.Rolling.Add(stats.Evaluated, 1, now)
		c.Latency.Observe(ri.wafTime, now)
	}
	switch outcome {
	case decide.Blocked:
		c.Rolling.Add(stats.Blocked, 1, now)
		if !ri.stopped && !ri.waiting && !ri.quiet && !ri.joined {
			c.Rolling.Add(stats.Incidents, 1, now)
		}
	case decide.WouldBlock:
		c.Rolling.Add(stats.WouldBlock, 1, now)
	}
}

// eventEmitted decides whether this request writes an event (and whether it
// counts as sampled), before the monitor records it.
func (g *Gate) eventEmitted(ri *reqInfo, outcome string, now time.Time, set *Settings) bool {
	if g.Events == nil {
		return false
	}
	a := ri.analysis
	// A would_block of the crawler policy alone is sampled too (FEAT-07):
	// a crawler must not fill the event store.
	interesting := !ri.stopped && !ri.waiting && !ri.quiet && (outcome != decide.Passed && !ri.crawlerOnly || ri.facts.FromOwnAddress() || (a != nil && len(a.Matches) > 0))
	// A client that left leaves no event at all (ADR-0003).
	emitted := ri.limit != hard_limits.ErrClientGone && (interesting || g.sample(now, set))
	ri.sampled = emitted && !interesting
	return emitted
}

// countRules records the hit of every matched rule in the shared counters
// and returns their ids for the incident and the event.
func (g *Gate) countRules(ri *reqInfo, now time.Time) []string {
	a := ri.analysis
	if a == nil {
		return nil
	}
	c := g.Counters
	var ruleIDs []string
	for i := range a.Matches {
		m := &a.Matches[i]
		id := m.Key()
		ruleIDs = append(ruleIDs, id)
		if c != nil {
			c.Hits.Add(id, now)
			c.Hits.Note(id, redact.Text(m.Msg))
		}
	}
	return ruleIDs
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

// QueueIncident stores an incident in the background (FEAT-05 behaviour
// blocks create one incident per block, not per request). Never blocks.
func (g *Gate) QueueIncident(in *store.Incident) {
	select {
	case g.incidents <- in:
	default:
		g.dropIncident(in.Incident)
	}
}

func (g *Gate) writeIncident(ri *reqInfo, ruleIDs []string, host string) {
	reason := ""
	sources := ri.decision.Sources
	if ri.limit != nil {
		reason = "limit " + ri.limit.Code
	} else if ri.analysis != nil {
		reason = ri.analysis.TopMsg
		ids := blockRuleIDs(ri.analysis)
		if len(ids) > 0 {
			reason = strings.Join(ids, ", ") + " " + reason
		}
	}
	if len(reason) > 300 {
		reason = reason[:300]
	}
	ip := ""
	if ri.facts.Client.IsValid() {
		ip = ri.facts.Client.String()
	}
	in := &store.Incident{Incident: ri.incident, EventID: ri.facts.EventID, Time: ri.facts.Start.UTC(), IP: ip, Status: "blocked",
		Reason: redact.Text(reason), Sources: sources, Host: host}
	select {
	case g.incidents <- in:
	default:
		g.dropIncident(ri.incident)
		if g.agg != nil && ri.aggKey.client != "" {
			g.agg.forget(ri.aggKey, ri.incident)
		}
	}
}

// msgIncidentQueueFull is the rate-limited warning of a full incident queue.
const msgIncidentQueueFull = "incident queue full, incidents not stored"

// dropIncident counts an incident that was not stored and logs it at most
// once per ratelog.Interval with the number suppressed (FEAT-04 fix round 2,
// re-measurement C: a flood wrote 589,781 lines, 89 MB in 3 min; ADR-0011
// section 5). Lock-free and allocation-free when suppressed.
func (g *Gate) dropIncident(incident string) {
	if n, ok := g.drops.Allow(g.Now()); ok && g.Log != nil {
		g.Log.Warn(ratelog.Msg(msgIncidentQueueFull, n), "incident", incident)
	}
}

var contentTypes = map[string]string{
	"application/x-www-form-urlencoded": "application/x-www-form-urlencoded", "multipart/form-data": "multipart/form-data",
	"application/json": "application/json", "application/xml": "application/xml", "text/xml": "application/xml", "text/plain": "text/plain",
}

func shapeContentType(ct string) string {
	if ct == "" {
		return "none"
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return "other"
	}
	if v, ok := contentTypes[mt]; ok {
		return v
	}
	if strings.HasSuffix(mt, "+json") {
		return "application/json"
	}
	return "other"
}

func (g *Gate) emit(r *http.Request, ri *reqInfo, ruleIDs []string, now time.Time, dur time.Duration) {
	ip := ""
	if ri.facts.Client.IsValid() {
		ip = ri.facts.Client.String()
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
	session := g.session(ri.facts.Client, r.UserAgent(), ri.facts.Start)
	data := events.Request{
		RequestID: ri.facts.RequestID, Incident: ri.incident,
		Client: events.Client{IP: ip, Port: ri.facts.ClientPort, Attribution: ri.facts.ClientAttribution, Allowlisted: ri.facts.FromOwnAddress(),
			Geo: events.Geo{Country: ri.facts.Geo.Country, City: trim(ri.facts.Geo.City, 128), ASN: ri.facts.Geo.ASN, ASOrg: trim(ri.facts.Geo.ASOrg, 256), NetClass: ri.facts.Geo.NetClass}},
		Method: method, Host: host, Path: path, Query: redact.Query(r.URL.RawQuery), Protocol: protocols[r.Proto],
		Status: ri.status, UserAgent: ua, SessionID: session, Rules: []events.MatchedRule{}, Outcome: ri.decision.Outcome, Mode: ri.facts.Mode,
		DurationMS: round3(float64(dur) / float64(time.Millisecond)), WAFMS: round3(float64(ri.wafTime) / float64(time.Millisecond)),
		Sampled: ri.sampled,
	}
	if ri.facts.ClientPort <= 0 || ri.facts.ClientAttribution != clientip.TCPPeer {
		data.Client.Port = 0
	}
	if data.Status < 100 || data.Status > 599 {
		data.Status = 502
	}
	if ri.decision.Outcome == decide.WouldBlock {
		data.WouldBlockReason = ri.decision.WouldBlockReason
	}
	score := 0
	if a := ri.analysis; a != nil {
		score = a.Score
		ct := shapeContentType(r.Header.Get("Content-Type"))
		for _, m := range a.Matches {
			if len(data.Rules) >= 128 {
				break
			}
			mr := events.MatchedRule{ID: m.ID, Repository: m.Source, Msg: trim(redact.Text(m.Msg), 512), Severity: m.Severity}
			if m.Source == waf.SourceInternal {
				mr.Repository = rules.RepoCRS.String() // the engine's own rules (200000..200099)
			}
			if m.Hub != nil {
				mr.Crowdsec = &events.CrowdsecRuleRef{Name: m.Hub.Name, Version: m.Hub.Version, Label: m.Hub.Label, CVEs: m.Hub.CVEs}
			}
			if m.Location != "" {
				mr.MatchShape = &msg.MatchShape{Location: m.Location, ContentType: ct, LenBucket: msg.LenBucket(m.ValueLen)}
			}
			data.Rules = append(data.Rules, mr)
		}
	}
	data.Score = score
	typ := events.RequestEvaluated
	if ri.decision.Outcome == decide.Blocked && ri.incident != "" {
		typ = events.RequestBlocked
	}
	summary := ""
	if ri.limit != nil {
		summary = "hard limit " + ri.limit.Code
	}
	var body any = data
	if len(ri.checkedPaths) > 0 {
		body = eventlog.RequestData{Request: data, CheckedPaths: ri.checkedPaths}
	}
	g.Events.EmitWithID(ri.facts.EventID, typ, ri.facts.Start, body, eventlog.Index{
		IP: ip, Country: ri.facts.Geo.Country, ASN: ri.facts.Geo.ASN, Method: method, Host: host, Path: path, Status: data.Status, Score: score,
		Outcome: ri.decision.Outcome, Rules: ruleIDs, Incident: ri.incident, Session: session, UA: ua, Summary: summary,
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

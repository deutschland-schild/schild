// This file holds the end of a request: forwarding, the block page and the record with its
// incident and its event.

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
		defer state.recheck.LeaveStream()
		defer stream.end()
	}
	next.ServeHTTP(sw, r)
	state.UpstreamDuration = time.Since(t0)
	state.Status = sw.status
	state.Forwarded = true
	state.finish()
}

func (g *Gate) block(w http.ResponseWriter, r *http.Request, state *requestState) {
	g.countAbort(state)
	if g.overload(w, r, state) {
		return
	}
	if !state.quiet {
		g.drawIncident(state)
	}
	if state.limit != nil {
		state.refusedByLimit()
	}
	g.drain(w, r, state)
	blockpage.Write(w, r, state.Status, state.Incident, state.Facts.Start)
	state.finish()
}

// requestIDRe is the events.schema.json request_id format.
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

var protocols = map[string]string{"HTTP/1.0": "http/1.0", "HTTP/1.1": "http/1.1", "HTTP/2.0": "h2", "HTTP/3.0": "h3"}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

// RecordRequest writes down what became of the request: counters, metrics,
// incident, event and what the listeners make of it. Of a request that was checked more than once, s is the state
// of the last check.
func (s *requestState) RecordRequest(request hot_path.FinishedRequest) {
	g, now := s.gate, request.Facts.Start.Add(request.Duration)
	outcome := request.Outcome
	if request.LimitCode == hard_limits.ErrClientGone.Code {
		// Nobody blocked this request: the client left or stalled (ADR-0003).
		outcome = bodylimit.OutcomeClientGone
	}
	g.countOutcome(&request, outcome, now)
	if g.Summary != nil {
		g.Summary(outcome, request.Facts.Geo.Country, now)
	}
	// Before the listeners: the monitoring shows a request with its event.
	request.Logged, request.Sampled = g.isLogged(&request, now)
	if g.Metrics != nil {
		g.Metrics.Requests.WithLabelValues(outcome).Inc()
		if request.WAFInspected {
			g.Metrics.WAFSeconds.Observe(request.WAFDuration.Seconds())
		}
	}
	if s.watched != nil && !request.Answered {
		s.watched.Finished(request)
	}
	s.mods.tellFinished(request)
	if request.DrewIncident() && g.Events != nil {
		g.writeIncident(&request, s.incidentKey)
	}
	if request.Logged {
		g.emit(&request)
	}
}

// RecordPanic tells the listeners of a request whose handler panicked and was answered 503
// by the Caddy adapter. website is that of the site block.
func (g *Gate) RecordPanic(r *http.Request, website string) {
	g.mods.Load().tellFinished(hot_path.FinishedRequest{Panicked: true, Request: r, Status: http.StatusServiceUnavailable,
		Facts: hot_path.RequestFacts{Website: g.websiteOf(r, website)}})
}

// isLogged decides whether this request writes an event, and whether it counts as sampled.
// Requests stopped by a running behaviour block, a rate limit or an overload are sampled like
// unremarkable ones: the hit itself is its own event, and a flood from a blocked address must
// not flood the event store.
func (g *Gate) isLogged(request *hot_path.FinishedRequest, now time.Time) (logged, sampled bool) {
	// A client that left leaves no event at all (ADR-0003).
	if g.Events == nil || request.LimitCode == hard_limits.ErrClientGone.Code {
		return false, false
	}
	// A limit that draws no incident is one of an overload. A would_block of the crawler
	// policy alone is sampled too (FEAT-07): a crawler must not fill the event store.
	refusedQuietly := request.LimitCode != "" && request.Incident == ""
	remarkable := !request.Answered && !refusedQuietly &&
		(request.Outcome != decide.Passed && !request.CrawlersDecided || request.Facts.FromOwnAddress() || len(request.WAFRuleKeys) > 0)
	if remarkable {
		return true, false
	}
	logged = g.sample(now, g.settings.Load())
	return logged, logged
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

func (g *Gate) writeIncident(request *hot_path.FinishedRequest, key event_log.IncidentKey) {
	reason := ""
	if request.LimitCode != "" {
		reason = "limit " + request.LimitCode
	} else {
		reason = request.WAFTopMessage
		if ids := request.WAFBlockingRules; len(ids) > 0 {
			reason = strings.Join(ids, ", ") + " " + reason
		}
	}
	if len(reason) > 300 {
		reason = reason[:300]
	}
	ip := ""
	if request.Facts.Client.IsValid() {
		ip = request.Facts.Client.String()
	}
	g.Events.QueueIncident(&stored_events.Incident{Incident: request.Incident, EventID: request.Facts.EventID, Time: request.Facts.Start.UTC(), IP: ip, Status: "blocked",
		Reason: redact.Text(reason), Sources: request.Sources, Host: request.Request.Host}, key)
}

// maxEventRules is what the schema of the events allows.
const maxEventRules = 128

func (g *Gate) emit(request *hot_path.FinishedRequest) {
	r, facts := request.Request, &request.Facts
	ip := ""
	if facts.Client.IsValid() {
		ip = facts.Client.String()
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
	session := g.session(facts.Client, r.UserAgent(), facts.Start)
	data := events.Request{
		RequestID: facts.RequestID, Incident: request.Incident,
		Client: events.Client{IP: ip, Port: facts.ClientPort, Attribution: facts.ClientAttribution, Allowlisted: facts.FromOwnAddress(),
			Geo: events.Geo{Country: facts.Geo.Country, City: trim(facts.Geo.City, 128), ASN: facts.Geo.ASN, ASOrg: trim(facts.Geo.ASOrg, 256), NetClass: facts.Geo.NetClass}},
		Method: method, Host: host, Path: path, Query: redact.Query(r.URL.RawQuery), Protocol: protocols[r.Proto],
		Status: request.Status, UserAgent: ua, SessionID: session, Rules: []events.MatchedRule{}, Score: request.WAFScore, Outcome: request.Outcome, Mode: facts.Mode,
		DurationMS: round3(float64(request.Duration) / float64(time.Millisecond)), WAFMS: round3(float64(request.WAFDuration) / float64(time.Millisecond)),
		Sampled: request.Sampled,
	}
	if facts.ClientPort <= 0 || facts.ClientAttribution != clientip.TCPPeer {
		data.Client.Port = 0
	}
	if data.Status < 100 || data.Status > 599 {
		data.Status = 502
	}
	if request.Outcome == decide.WouldBlock {
		data.WouldBlockReason = request.WouldBlockReason
	}
	if n := min(len(request.WAFFindings), maxEventRules); n > 0 {
		data.Rules = request.WAFFindings[:n]
	}
	typ := events.RequestEvaluated
	if request.Outcome == decide.Blocked && request.Incident != "" {
		typ = events.RequestBlocked
	}
	summary := ""
	if request.LimitCode != "" {
		summary = "hard limit " + request.LimitCode
	}
	var body any = data
	if len(request.CheckedPaths) > 0 {
		body = event_log.RequestData{Request: data, CheckedPaths: request.CheckedPaths}
	}
	g.Events.EmitWithID(facts.EventID, typ, facts.Start, body, event_log.Index{
		IP: ip, Country: facts.Geo.Country, ASN: facts.Geo.ASN, Method: method, Host: host, Path: path, Status: data.Status, Score: data.Score,
		Outcome: request.Outcome, Rules: request.WAFRuleKeys, Incident: request.Incident, Session: session, UA: ua, Summary: summary,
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

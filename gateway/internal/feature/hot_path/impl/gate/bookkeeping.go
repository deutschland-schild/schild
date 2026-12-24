// This file holds the end of a request: forwarding, the block page and the record.

package gate

import (
	mrand "math/rand/v2"
	"net/http"
	"regexp"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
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
		state.drawIncident()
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

// RecordRequest counts the request and tells the listeners what became of it. Of a request
// that was checked more than once, s is the state of the last check.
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
	// Before the listeners: the monitoring shows a request with its event, whether the events
	// had their turn before or not.
	request.Logged, request.Sampled = s.isLogged(&request, now)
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
func (s *requestState) isLogged(request *hot_path.FinishedRequest, now time.Time) (logged, sampled bool) {
	// A client that left leaves no event at all (ADR-0003).
	if s.mods.nobodyWritesEvents() || request.LimitCode == hard_limits.ErrClientGone.Code {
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
	logged = s.gate.sample(now, s.gate.settings.Load())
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

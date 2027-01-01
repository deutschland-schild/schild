// This file holds the end of a request: forwarding, the block page and the record.

package request_path

import (
	mrand "math/rand/v2"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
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

// RecordRequest tells the listeners what became of the request. Of a request that was checked
// more than once, s is the state of the last check.
func (s *requestState) RecordRequest(request hot_path.FinishedRequest) {
	// Before the listeners: the monitoring shows a request with its event, whether the events
	// had their turn before or not.
	request.Logged, request.Sampled = s.isLogged(&request)
	if s.watched != nil && !request.Answered {
		s.watched.Finished(request)
	}
	s.gate.tellListeners(s.mods, request)
}

// RecordPanic tells the listeners of a request whose handler panicked and was answered 503
// by the Caddy adapter. website is that of the site block.
func (g *Gate) RecordPanic(r *http.Request, website string) {
	g.tellListeners(g.mods.Load(), hot_path.FinishedRequest{Panicked: true, Request: r, Status: http.StatusServiceUnavailable,
		Facts: hot_path.RequestFacts{Website: g.Attribution.WebsiteOf(r, website)}})
}

// tellListeners comes after the answer and still inside the request. The listeners have no
// order among them.
func (g *Gate) tellListeners(mods *Modules, request hot_path.FinishedRequest) {
	requestCounting{g}.Finished(request)
	for _, stage := range mods.Finished {
		stage.Finished(request)
	}
}

// isLogged decides whether this request writes an event, and whether it counts as sampled.
// Requests stopped by a running behaviour block, a rate limit or an overload are sampled like
// unremarkable ones: the hit itself is its own event, and a flood from a blocked address must
// not flood the event store.
func (s *requestState) isLogged(request *hot_path.FinishedRequest) (logged, sampled bool) {
	// A client that left leaves no event at all (ADR-0003). A quiet bypass_waf
	// allowlist entry suppresses normal request events (RFC-0187), keeping
	// hard-limit refusals and incidents.
	if s.mods.nobodyWritesEvents() || request.LimitCode == hard_limits.ErrClientGone.Code || request.SuppressedByQuietAllowlist() {
		return false, false
	}
	// A limit that draws no incident is one of an overload. A would_block of the crawler
	// policy alone is sampled too (FEAT-07): a crawler must not fill the event store.
	refusedQuietly := request.LimitCode != "" && request.Incident.IsZero()
	remarkable := !request.Answered && !refusedQuietly &&
		(request.Outcome != decide.Passed && !request.CrawlersDecided || request.Facts.FromOwnAddress() || len(request.WAFRuleKeys) > 0)
	if remarkable {
		return true, false
	}
	logged = s.gate.sample(request.Facts.Start.Add(request.Duration), s.gate.settings.Load())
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

package gate

import (
	mrand "math/rand/v2"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/contract/waitingpage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/waitpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// SetWaitingPage switches the waiting page (schild.yaml
// waiting_page.enabled, FEAT-03; on by default).
func (g *Gate) SetWaitingPage(on bool) { g.waitingOff.Store(!on) }

// WaitingPage reports whether the waiting page is on.
func (g *Gate) WaitingPage() bool { return !g.waitingOff.Load() }

// overloadReason is the fail-closed reason of a refused request that may
// get the waiting page (waf_busy, waf_timeout, body_busy, also for the request
// limits of ADR-0003), "" otherwise (not_ready,
// every other limit, a WAF block).
func overloadReason(state *requestState) string {
	switch {
	case state.limit == hard_limits.ErrBusy:
		return waitingpage.ReasonWAFBusy
	case state.limit == hard_limits.ErrTimeout && !state.notReady:
		return waitingpage.ReasonWAFTimeout
	case state.limit == hard_limits.ErrBodyBusy, state.limit == hard_limits.ErrBodyShareBusy, state.limit == hard_limits.ErrBodyWaitShareBusy,
		state.limit == hard_limits.ErrRequestBusy, state.limit == hard_limits.ErrRequestShareBusy:
		return waitingpage.ReasonBodyBusy
	}
	return ""
}

// overload answers a request refused because schild is overloaded while the
// waiting page is on (FEAT-03, contracts/waiting-page.md): the waiting page for
// a document navigation, 503 problem details for everything else, both with
// a jittered Retry-After. It reports false when the request is not such a
// case (the caller answers as before FEAT-03).
//
// This runs exactly when the gateway is overloaded, so it does no WAF work,
// no database write and no lookup: the page is pre-rendered (waitpage), the jitter comes from the
// per-thread runtime generator (math/rand/v2, no global lock), and a waiting
// page creates no incident.
func (g *Gate) overload(w http.ResponseWriter, r *http.Request, state *requestState) bool {
	reason := overloadReason(state)
	if reason == "" || g.waitingOff.Load() {
		return false
	}
	draw := mrand.Uint32()
	if g.jitter != nil {
		draw = g.jitter()
	}
	d := waitingpage.Decide(waitingpage.Input{
		Reason: reason, Enabled: true, Method: r.Method, Headers: decisionHeaders(r.Header),
		Host: r.Host, Website: state.facts.Website, JitterDraw: draw,
	})
	if d.Answer == waitingpage.AnswerUnchanged {
		return false
	}
	status := state.limit.Status
	state.status = status
	state.decision = decide.Output{Outcome: decide.Blocked, Status: status, Sources: []string{"limit:" + state.limit.Code}}
	if g.Metrics != nil {
		g.Metrics.HardLimits.WithLabelValues(state.limit.Code).Inc()
	}
	g.drain(w, r, state)
	markOwn(w)
	switch d.Answer {
	case waitingpage.AnswerWaitingPage:
		state.waiting = true
		waitpage.Write(w, d, state.facts.Start)
	default: // AnswerProblem
		if !state.quiet {
			g.drawIncident(state)
		}
		blockpage.WriteProblem(w, state.incident, *d.RetryAfter, *d.Body)
	}
	g.finish(r, state)
	return true
}

// stripMarker removes a Schild-Waiting header from a response the backend
// (the next handler) is sending, so an app cannot fake the waiting page
// marker (FEAT-03 amendment, contracts/waiting-page.md section 4). schild's own
// answers keep it: they are written before forwarding, or marked own by
// markOwn when a re-checking schild further down the chain writes them.
func (s *statusWriter) stripMarker() {
	if !s.forwarding || s.own {
		return
	}
	delete(s.ResponseWriter.Header(), waitingpage.MarkerHeader)
}

// markOwn marks every gate writer around w (the chain of Unwrap) as carrying
// schild's own answer: a schild that re-checks the request further down a
// Caddy route (FEAT-11, FEAT-13) writes its waiting page through the writer of the
// first, which must not strip that marker.
func markOwn(w http.ResponseWriter) {
	for w != nil {
		if s, ok := w.(*statusWriter); ok {
			s.own = true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return
		}
		w = u.Unwrap()
	}
}

// websiteOf is the website of a request (FEAT-04): ofRoute, that of the site block Caddy
// chose, and without one that of the Host ("" for none).
func (g *Gate) websiteOf(r *http.Request, ofRoute string) string {
	if ofRoute != "" || g.WebsiteOfHost == nil {
		return ofRoute
	}
	return g.WebsiteOfHost(r.Host)
}

// decisionHeaders reads the request headers of the decision; a repeated
// header is its values joined with ", " (only then does this allocate).
func decisionHeaders(h http.Header) waitingpage.Headers {
	return waitingpage.Headers{
		Accept: joined(h["Accept"]), AcceptLanguage: joined(h["Accept-Language"]), SecFetchDest: joined(h["Sec-Fetch-Dest"]),
		SecFetchMode: joined(h["Sec-Fetch-Mode"]), XRequestedWith: joined(h["X-Requested-With"]),
	}
}

func joined(v []string) string {
	switch len(v) {
	case 0:
		return ""
	case 1:
		return v[0]
	}
	return strings.Join(v, ", ")
}

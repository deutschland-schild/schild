package request_path

import (
	mrand "math/rand/v2"
	"net/http"

	"github.com/deutschland-schild/schild/contract/waitingpage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/waitpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
)

// SetWaitingPage switches the waiting page (schild.yaml
// waiting_page.enabled, FEAT-03; on by default).
func (g *Gate) SetWaitingPage(on bool) { g.waitingOff.Store(!on) }

// WaitingPage reports whether the waiting page is on.
func (g *Gate) WaitingPage() bool { return !g.waitingOff.Load() }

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
	reason := waitpage.ReasonOf(state.limit, state.NotReady)
	if reason == "" || g.waitingOff.Load() {
		return false
	}
	draw := mrand.Uint32()
	if g.jitter != nil {
		draw = g.jitter()
	}
	d := waitingpage.Decide(waitingpage.Input{
		Reason: reason, Enabled: true, Method: r.Method, Headers: waitpage.HeadersOf(r.Header),
		Host: r.Host, Website: state.Facts.Website, JitterDraw: draw,
	})
	if d.Answer == waitingpage.AnswerUnchanged {
		return false
	}
	state.refusedByLimit()
	g.drain(w, r, state)
	markOwn(w)
	switch d.Answer {
	case waitingpage.AnswerWaitingPage:
		state.WaitingPage = true
		waitpage.Write(w, d, state.Facts.Start)
	default: // AnswerProblem
		if !state.quiet {
			state.drawIncident()
		}
		blockpage.WriteProblem(w, state.Incident, *d.RetryAfter, *d.Body)
	}
	state.finish()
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

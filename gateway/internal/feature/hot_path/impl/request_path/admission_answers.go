// This file holds what the gate asks of the admission, and the answers of a request that is
// refused there.

package request_path

import (
	mrand "math/rand/v2"
	"net/http"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/waitingpage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/waitpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
)

// endRequest ends the count of this request. A schild further down the chain
// holds no admission of its own, so it never reaches this count.
func (state *requestState) endRequest() {
	if state.waitAdmission != nil {
		state.recheck.NotePlace(false)
		state.waitAdmission.End()
	}
}

// admitRequest takes the place of a request, or answers it and returns false.
// While an evaluation further up the chain holds the place, a nested one needs
// none: one request counts once (FEAT-11, FEAT-13). An evaluation that follows the first one
// (handle_errors) takes a new place, the first one has given it back.
func (g *Gate) admitRequest(w http.ResponseWriter, r *http.Request, state *requestState, set *Settings) bool {
	if state.recheck.PlaceHeld() {
		return true
	}
	adm, d := g.admission.AdmitRequest(set.Requests, state.Facts.Client, state.Facts.Geo.NetClass, g.draw(), g.Metrics)
	if d.Admitted {
		state.waitAdmission = adm
		state.recheck.NotePlace(true)
		return true
	}
	g.refuse(w, r, state, d)
	return false
}

// draw is the random value of a refusal.
func (g *Gate) draw() uint32 {
	if g.jitter != nil {
		return g.jitter()
	}
	return mrand.Uint32()
}

// refuse answers a request the admission of bodies or requests turned away: no
// incident, its event sampled like an unremarkable request.
func (g *Gate) refuse(w http.ResponseWriter, r *http.Request, state *requestState, d bodylimit.Decision) {
	state.quiet = true
	state.limit = admission.RefusalOf(*d.Status, *d.Code)
	if *d.Status != http.StatusTooManyRequests {
		g.block(w, r, state)
		return
	}
	g.countAbort(state)
	state.refusedByLimit()
	g.drain(w, r, state)
	blockpage.WriteBodyShare(w, r, waitingpage.Document(r.Method, waitpage.HeadersOf(r.Header)), state.limit.Code, *d.RetryAfter, state.Facts.Start)
	state.finish()
}

// endRead ends the count of this request's body.
func (state *requestState) endRead() { state.admission.End() }

// admitBody takes the admission of a request with a body, or answers it and
// returns false. A request holds one admission however often it is evaluated
// (FEAT-11, FEAT-13).
func (g *Gate) admitBody(w http.ResponseWriter, r *http.Request, state *requestState, set *Settings) bool {
	if state.recheck.BodyAdmitted() {
		return true
	}
	adm, d := g.admission.AdmitBody(set.Body, state.Facts.Client, state.Facts.Geo.NetClass, r.ContentLength, g.draw(), g.Metrics)
	if d.Admitted {
		state.admission = adm
		state.recheck.NoteBodyAdmitted()
		return true
	}
	g.refuse(w, r, state, d)
	return false
}

// countAbort counts a body that was refused or ended early.
func (g *Gate) countAbort(state *requestState) {
	if reason := admission.AbortReason(state.limit); reason != "" && g.Metrics != nil {
		g.Metrics.BodiesAborted.WithLabelValues(reason).Inc()
	}
}

// drain reads a little of an unread body before a refusal (admission.Drain).
func (g *Gate) drain(w http.ResponseWriter, r *http.Request, state *requestState) {
	if !state.body.ended && g.admission.Drain(w, r) {
		state.closeNow = true
	}
}

// clientGone ends a request whose client left or stalled while its body was
// read: no incident, no event, no body_read_error, only the counter. The status
// goes out for a client that stalled or only closed its sending side, so that it
// never reads a 200 for a body nobody saw.
func (g *Gate) clientGone(w http.ResponseWriter, state *requestState) {
	state.quiet = true
	g.countAbort(state)
	state.enterLimit()
	w.WriteHeader(state.Status)
	state.finish()
}

// SetMemoryPressure sets the level of bodylimit.Pressure for the admissions
// that follow.
func (g *Gate) SetMemoryPressure(level int) {
	g.admission.SetMemoryPressure(level)
	if g.Metrics != nil {
		g.Metrics.MemoryPressure.Set(float64(level))
	}
}

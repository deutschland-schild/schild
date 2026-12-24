// Package recheck makes one record of a request that is checked more than once.
package recheck

import (
	"context"
	"net/http"
	"slices"
	"sync"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// Recheck makes one record of a request that schild may check more than once (FEAT-11,
// contract monitoring.Recheck): in the site block, then in handle_errors after a handle_path
// strip, or after a rewrite that follows a schild handler. Such a request counts once
// everywhere and has at most one event, with the joined result and the paths of the checks.
//
// The handler keeps one Recheck per request (a Caddy request variable) and hands it to every
// check (ServeRouted). Checks nest (a schild further down the chain of a schild) or follow
// each other (handle_errors runs after the route returned its error). The request is
// recorded when the outermost check ends and no error went back to Caddy, else when the next
// check ends, at the latest when Caddy is done with the request (its context ends).
//
// A nil Recheck is that of a request with one check.
type Recheck struct {
	mu            sync.Mutex // for all fields below
	running       int        // checks
	started       int        // checks
	mayFollow     bool       // an error went back to Caddy: handle_errors may check again
	endRegistered bool       // recordAtTheEnd waits for the end of the request
	bodyAdmitted  bool       // one admission of the body per request (ADR-0003)
	placeHeld     bool       // a check holds the place of this request (ADR-0003)
	streamCounted bool       // a check counts this request as a WebSocket (openStream)
	finished      []FinishedCheck
}

// FinishedCheck is one check of a request that came to its end.
type FinishedCheck struct {
	place int // among the checks, in the order they started
	// Request is the record as this check alone would have it.
	Request *hot_path.FinishedRequest
	// RulesHaveResult: the rules came to a result, and the findings are one.
	RulesHaveResult bool
	// Recorder gets the joined record when this check was the last one.
	Recorder RecordsRequest
}

// RecordsRequest writes down what became of a request. It is called once per request.
type RecordsRequest interface {
	RecordRequest(request hot_path.FinishedRequest)
}

// NewRecheck returns the state of one request.
func NewRecheck() *Recheck { return &Recheck{} }

// MayFollow notes that an error goes back to Caddy (ingress mode), so
// handle_errors may run another schild for the same request.
func (r *Recheck) MayFollow() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.mayFollow = true
	r.mu.Unlock()
}

// BodyAdmitted reports whether an earlier check admitted the body.
func (r *Recheck) BodyAdmitted() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bodyAdmitted
}

// NoteBodyAdmitted records that the body of this request holds its admission.
func (r *Recheck) NoteBodyAdmitted() {
	if r != nil {
		r.mu.Lock()
		r.bodyAdmitted = true
		r.mu.Unlock()
	}
}

// PlaceHeld reports whether a running check holds the place of the request.
func (r *Recheck) PlaceHeld() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.placeHeld
}

// NotePlace records that a check took the place of the request or gave it back.
func (r *Recheck) NotePlace(held bool) {
	if r != nil {
		r.mu.Lock()
		r.placeHeld = held
		r.mu.Unlock()
	}
}

// TakeStream reports whether the caller is the one that counts the request as a WebSocket.
func (r *Recheck) TakeStream() bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	taken := r.streamCounted
	r.streamCounted = true
	return !taken
}

// LeaveStream records that the WebSocket of the request ended.
func (r *Recheck) LeaveStream() {
	if r != nil {
		r.mu.Lock()
		r.streamCounted = false
		r.mu.Unlock()
	}
}

// Begin starts a check. Finish or Abandon ends it, once, with the place it gets here.
func (r *Recheck) Begin() (place int) {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running++
	r.started++
	return r.started
}

// Finish ends a check, and records the request once every check of it is done.
func (r *Recheck) Finish(ctx context.Context, place int, check FinishedCheck) {
	if r == nil {
		check.Recorder.RecordRequest(*check.Request)
		return
	}
	check.place = place
	r.end(ctx, &check)
}

// Abandon ends a check that came to no result: a panic below it.
func (r *Recheck) Abandon(ctx context.Context) {
	if r != nil {
		r.end(ctx, nil)
	}
}

func (r *Recheck) end(ctx context.Context, check *FinishedCheck) {
	checks, waitForEnd := r.leave(check)
	if waitForEnd {
		context.AfterFunc(ctx, r.recordAtTheEnd)
	}
	recordChecks(checks)
}

// leave returns the checks to record when the request is complete. waitForEnd asks for the
// record at the end of the request, once per request.
func (r *Recheck) leave(check *FinishedCheck) (checks []FinishedCheck, waitForEnd bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running--
	if check != nil {
		r.finished = append(r.finished, *check)
	}
	if r.running > 0 || len(r.finished) == 0 {
		return nil, false
	}
	if r.mayFollow {
		r.mayFollow = false
		waitForEnd = !r.endRegistered
		r.endRegistered = true
		return nil, waitForEnd
	}
	return r.takeFinished(), false
}

// recordAtTheEnd records what is left when Caddy is done with the request.
func (r *Recheck) recordAtTheEnd() {
	r.mu.Lock()
	var checks []FinishedCheck
	if r.running == 0 {
		checks = r.takeFinished()
	}
	r.mu.Unlock()
	recordChecks(checks)
}

// takeFinished returns the finished checks in the order they started (mu held).
func (r *Recheck) takeFinished() []FinishedCheck {
	checks := r.finished
	r.finished = nil
	slices.SortFunc(checks, func(a, b FinishedCheck) int { return a.place - b.place })
	return checks
}

func recordChecks(checks []FinishedCheck) {
	if len(checks) > 0 {
		checks[len(checks)-1].Recorder.RecordRequest(join(checks))
	}
}

// join makes one record of the checks of a request, in the order they ran (contract
// monitoring.Recheck): the last check's stop, else would_block when any check was
// would_block, else passed. The path is that of the last check.
func join(checks []FinishedCheck) hot_path.FinishedRequest {
	joined := *checks[len(checks)-1].Request
	if len(checks) == 1 {
		return joined
	}
	in := make([]cm.Evaluation, len(checks))
	for i, check := range checks {
		in[i] = cm.Evaluation{Path: redact.Path(check.Request.Request.URL.EscapedPath()), Outcome: check.outcome()}
	}
	result, err := cm.Recheck(in)
	if err != nil {
		// Only the last check can stop a request. Should an earlier one have stopped it, the
		// last one is recorded alone.
		return joined
	}
	joined.Rechecked, joined.CheckedPaths = true, result.CheckedPaths
	end := joined.Facts.Start.Add(joined.Duration)
	joined.Facts.Start = checks[0].Request.Facts.Start
	joined.Duration = end.Sub(joined.Facts.Start)
	joined.WAFDuration = 0
	for _, check := range checks {
		one := check.Request
		joined.WAFDuration += one.WAFDuration
		joined.WAFInspected = joined.WAFInspected || one.WAFInspected
		joined.BytesIn, joined.BytesOut = max(joined.BytesIn, one.BytesIn), max(joined.BytesOut, one.BytesOut)
		if joined.UpstreamFailure == hot_path.UpstreamAnswered {
			joined.UpstreamFailure = one.UpstreamFailure
		}
		if joined.UpstreamDuration == 0 {
			joined.UpstreamDuration = one.UpstreamDuration
		}
		joined.BehaviourOverObservedLimit = joined.BehaviourOverObservedLimit || one.BehaviourOverObservedLimit
		if result.Outcome == cm.OutcomeWouldBlock && one.Outcome == decide.WouldBlock && checks[len(checks)-1].Request.Outcome != decide.WouldBlock {
			// An earlier check would have blocked: the request is would_block with the reason
			// of the last one that did.
			joined.Outcome, joined.Sources, joined.WouldBlockReason, joined.CrawlersDecided = one.Outcome, one.Sources, one.WouldBlockReason, one.CrawlersDecided
		}
	}
	joinFindings(&joined, checks)
	return joined
}

// outcome is that of the check in the words of the contract. Which stop it was makes no
// difference there.
func (c FinishedCheck) outcome() string {
	switch request := c.Request; {
	case request.LimitCode != "", request.Answered, request.Outcome == decide.Blocked && !request.Forwarded:
		return cm.OutcomeBlockedWAF
	case request.Outcome == decide.WouldBlock:
		return cm.OutcomeWouldBlock
	}
	return cm.OutcomePassed
}

// AsChecked returns a copy of r as it is now (method, host, URL), so that a later rewrite
// does not change the path of the record.
func AsChecked(r *http.Request) *http.Request {
	cp := *r
	u := *r.URL
	cp.URL = &u
	return &cp
}

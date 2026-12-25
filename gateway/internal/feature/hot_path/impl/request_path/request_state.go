package request_path

import (
	"net/http"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/recheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// requestState is what the gate notes of a request on its way. Nobody else sees it. What
// remains at the end is the FinishedRequest in it: whatever a listener may want to know is a
// field there, and not here.
//
// A request that is checked more than once has one for each check (Recheck).
type requestState struct {
	hot_path.FinishedRequest

	gate *Gate
	mods *Modules // those of the config the request began with

	// sw and body count the bytes. They lie in here, so that counting adds no allocation.
	sw   statusWriter
	body countingBody

	// limit is the hard limit that refuses the request, nil for none.
	limit *hard_limits.LimitError
	// quiet: refused by the limits of waiting requests and bodies (ADR-0003). There is no
	// incident, and the event is sampled like that of an unremarkable request.
	quiet bool
	// closeNow: a refused body under memory pressure ends its connection with the answer
	// (admission.CloseConnection, ADR-0003).
	closeNow bool
	// admission counts the body while it is read, waitAdmission the request until it ended
	// (ADR-0003).
	admission     *admission.AdmittedBody
	waitAdmission *admission.AdmittedRequest

	// What the stages want to have back later. The gate does not look into watched.
	watched  hot_path.WatchedRequest // nil: the address of the client is not known
	crawlers hot_path.StageResult

	// rulesHaveResult: the rules came to a result, and the findings are one.
	rulesHaveResult bool

	recheck *recheck.Recheck // nil: the request is checked once
	place   int              // of this check among those of recheck
	left    bool             // this check has told recheck that it ended
}

// enterDecision replaces every decision before it. The status is that of the answer when the
// request is stopped.
func (s *requestState) enterDecision(decision decide.Output) {
	s.Outcome, s.Sources, s.WouldBlockReason, s.Status = decision.Outcome, decision.Sources, decision.WouldBlockReason, decision.Status
}

// enterLimit: the hard limit of the request stops it.
func (s *requestState) enterLimit() {
	s.LimitCode = s.limit.Code
	s.enterDecision(decide.Output{Outcome: decide.Blocked, Status: s.limit.Status, Sources: []decisions.Source{decisions.Limit(s.limit.Code)}})
}

// refusedByLimit is enterLimit for a request that the gateway refuses.
func (s *requestState) refusedByLimit() {
	s.enterLimit()
	if m := s.gate.Metrics; m != nil {
		m.HardLimits.WithLabelValues(s.limit.Code).Inc()
	}
}

func (s *requestState) enterFindings(found hot_path.InspectionFindings) {
	s.WAFFindings, s.WAFRuleKeys, s.WAFTopRules = found.Rules, found.RuleKeys, found.TopRules
	s.WAFBlockingRules, s.WAFCountedRules = found.BlockingRules, found.CountedRules
	s.WAFScore, s.WAFTopMessage = found.Score, found.TopMessage
}

// enterCrawlers turns a request that the crawler policy would have blocked into would_block,
// when nothing else decided more (FEAT-07).
func (s *requestState) enterCrawlers() {
	if s.crawlers.Outcome == hot_path.WouldHaveBlocked && s.Outcome == decide.Passed {
		s.Outcome, s.WouldBlockReason, s.Sources = decide.WouldBlock, s.crawlers.Reason, s.crawlers.Sources
		s.CrawlersDecided = true
	}
}

// enterEnd completes the FinishedRequest, but for what recordRequest decides.
func (s *requestState) enterEnd(now time.Time) {
	s.enterCrawlers()
	s.Duration = now.Sub(s.Facts.Start)
	s.Timed = s.Status != http.StatusSwitchingProtocols && !strings.HasPrefix(s.sw.Header().Get("Content-Type"), "text/event-stream")
	s.BytesIn, s.BytesOut, s.UpstreamFailure = s.body.n, s.sw.bytes, s.sw.upstream
	if s.Forwarded {
		s.ResponseHeader = s.sw.Header()
	}
	if s.limit != nil {
		s.WAFCountedRules = nil
	}
}

// finish ends the check. The request is recorded once every check of it is done (Recheck).
func (s *requestState) finish() {
	if s.closeNow {
		admission.CloseConnection(s.sw.ResponseWriter)
	}
	s.enterEnd(s.gate.Now())
	s.left = true
	s.recheck.Finish(s.Request.Context(), s.place, recheck.FinishedCheck{Request: &s.FinishedRequest, RulesHaveResult: s.rulesHaveResult, Recorder: s})
}

// leaveUnfinished ends a check that came to no result: a panic below it.
func (s *requestState) leaveUnfinished() {
	if !s.left {
		s.left = true
		s.recheck.Abandon(s.Request.Context())
	}
}

var _ recheck.RecordsRequest = (*requestState)(nil)

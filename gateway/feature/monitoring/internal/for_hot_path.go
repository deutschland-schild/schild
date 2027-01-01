package internal

import (
	"net/http"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// FinishedStage counts every request (FEAT-11). Through a reload it is the same one: none is
// lost and none counts twice.
func (m *MonitoringService) FinishedStage() hot_path.FinishedStage {
	if m.state.monitor == nil {
		return hot_path.NoFinishedStage.FinishedStage()
	}
	return m.state.monitor
}

// Finished waits for no disk and keeps nothing of request. Requests matched by
// an operator bypass_waf entry with quiet set are skipped unless they hit a
// hard limit or drew an incident (RFC-0187).
func (m *Monitor) Finished(request hot_path.FinishedRequest) {
	if request.SuppressedByQuietAllowlist() {
		return
	}
	m.record(countedRequestOf(&request))
}

// countedRequestOf is what the monitoring wants to know of a request. It allocates only for
// one with a detection.
func countedRequestOf(request *hot_path.FinishedRequest) countedRequest {
	facts := &request.Facts
	q := countedRequest{R: request.Request, Website: facts.Website, Class: classOf(request), Status: request.Status, WaitingPage: request.WaitingPage,
		BytesIn: request.BytesIn, BytesOut: request.BytesOut, Total: request.Duration, UpstreamDur: request.UpstreamDuration, Timed: request.Timed, Rechecked: request.Rechecked,
		Client: facts.Client, Country: facts.Geo.Country, ASN: facts.Geo.ASN, ASOrg: facts.Geo.ASOrg, NetClass: facts.Geo.NetClass,
		Start: facts.Start, Score: request.WAFScore, RingRules: request.WAFTopRules, Crawler: request.CrawlersDecided}
	if q.Status == 0 {
		q.Status = http.StatusOK
	}
	wouldBlock := request.Outcome == decide.WouldBlock
	if wouldBlock {
		q.WBReason = request.WouldBlockReason
	}
	if q.Class == classForwarded {
		q.WouldBlock = wouldBlock
		q.WouldRL = request.BehaviourOverObservedLimit
		switch request.UpstreamFailure {
		case hot_path.UpstreamUnreachable:
			q.Upstream = upstreamError
		case hot_path.UpstreamTooSlow:
			q.Upstream = upstreamTimeout
		}
	}
	// A would_block of the crawler policy alone is no WAF detection (FEAT-07).
	alert := q.WouldBlock && !request.CrawlersDecided
	q.Detection = q.Class == classBlockedWAF || alert
	if q.Detection {
		q.Rules = distinct(request.WAFRuleKeys)
	}
	for q.NRingRules < uint8(len(q.RingRules)) && q.RingRules[q.NRingRules] != "" {
		q.NRingRules++
	}
	if request.Logged {
		q.EventID = facts.EventID
		// Pin the visitor's context: a request that drew its own incident, or
		// an alert with an event (observe mode, false positive review).
		q.Pin = request.DrewIncident() || alert
	}
	return q
}

func classOf(request *hot_path.FinishedRequest) requestClass {
	switch {
	case request.Panicked:
		return classFailPanic
	case request.LimitCode != "":
		return classOfLimit(request)
	case request.Answered:
		return classOfAnswer(request)
	case request.Outcome == decide.Blocked && !request.Forwarded:
		return classBlockedWAF
	}
	return classForwarded
}

// classOfLimit: a limit refuses with 503 when the gateway is the reason, and with another
// status when the request is.
func classOfLimit(request *hot_path.FinishedRequest) requestClass {
	if request.Status != http.StatusServiceUnavailable {
		return classRejectedLimit
	}
	switch request.LimitCode {
	case hard_limits.ErrBusy.Code:
		return classFailBusy
	case hard_limits.ErrTimeout.Code:
		if request.NotReady {
			return classFailNotReady
		}
		return classFailTimeout
	}
	return classFailBodyBusy
}

func classOfAnswer(request *hot_path.FinishedRequest) requestClass {
	switch {
	case request.CrawlersDecided:
		return classBlockedCrawler
	case request.Status == http.StatusTooManyRequests:
		return classRateLimited
	case len(request.Sources) > 0 && request.Sources[0] == decisions.DistributedShape:
		return classBlockedWAF // FEAT-06 shape_block counts with the WAF (contract)
	case request.HumanCheckAnswered:
		return classChallenged
	}
	return classBlockedBehaviour
}

// distinct lists every distinct rule id of a detection (FEAT-11 counts detections
// per rule id; no cut, so the per-rule counts stay exact). A detection
// allocates here; a clean request never gets this far.
func distinct(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

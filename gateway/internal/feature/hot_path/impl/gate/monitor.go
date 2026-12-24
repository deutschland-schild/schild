package gate

import (
	"net/http"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// record hands one finished request to the monitor (FEAT-11 counting point:
// every request that reached the handler, forwarded or stopped). The
// monitoring.Request lives on the stack; nothing here allocates for a request
// without a detection.
func (g *Gate) record(r *http.Request, state *requestState, dur time.Duration, emitted bool) {
	q := monitoring.Request{R: r, Website: state.facts.Website, Status: state.status, BytesIn: state.body.n, BytesOut: state.sw.bytes, Total: dur, UpstreamDur: state.upstreamDur,
		Client: state.facts.Client, Country: state.facts.Geo.Country, ASN: state.facts.Geo.ASN, ASOrg: state.facts.Geo.ASOrg, NetClass: state.facts.Geo.NetClass}
	if q.Status == 0 {
		q.Status = http.StatusOK
	}
	q.Class = classOf(state)
	q.WaitingPage = state.waiting
	if q.Class == monitoring.Forwarded {
		q.WouldBlock = state.decision.Outcome == decide.WouldBlock
		q.WouldRL = state.wouldRL
		q.Upstream = state.sw.upstream
	}
	// A would_block of the crawler policy alone is no WAF detection (FEAT-07).
	q.Detection = q.Class == monitoring.BlockedWAF || q.WouldBlock && !state.crawlerOnly
	q.Crawler = state.crawlerOnly || state.crawler == crawlerBlocked
	if q.Detection {
		q.Rules = distinct(state.found.RuleKeys)
	}
	// request ring (FEAT-11).
	q.Start = state.facts.Start
	if emitted {
		q.EventID = state.facts.EventID
	}
	q.Score, q.RingRules = state.found.Score, state.found.TopRules
	for q.NRingRules < uint8(len(q.RingRules)) && q.RingRules[q.NRingRules] != "" {
		q.NRingRules++
	}
	if state.decision.Outcome == decide.WouldBlock {
		q.WBReason = state.decision.WouldBlockReason
	}
	// Pin the visitor's context: a request that drew its own incident, or
	// an alert with an event (observe mode, false positive review).
	q.Pin = emitted && (state.incident != "" && !state.joined && !state.stopped || q.WouldBlock && !state.crawlerOnly)
	q.Timed = state.timed
	q.Rechecked = state.rechecked
	state.mods.Monitoring.Record(q)
}

func classOf(state *requestState) monitoring.Class {
	if l := state.limit; l != nil {
		switch l {
		case hard_limits.ErrBusy:
			return monitoring.FailBusy
		case hard_limits.ErrBodyBusy, hard_limits.ErrBodyShareBusy, hard_limits.ErrBodyWaitShareBusy, hard_limits.ErrRequestBusy, hard_limits.ErrRequestShareBusy:
			return monitoring.FailBodyBusy
		case hard_limits.ErrTimeout:
			if state.notReady {
				return monitoring.FailNotReady
			}
			return monitoring.FailTimeout
		}
		return monitoring.RejectedLimit
	}
	if state.crawler == crawlerBlocked {
		return monitoring.BlockedCrawler
	}
	if state.stopped {
		src := ""
		if len(state.decision.Sources) > 0 {
			src = state.decision.Sources[0]
		}
		switch {
		case state.status == http.StatusTooManyRequests:
			return monitoring.RateLimited
		case strings.HasPrefix(src, "distributed:shape"):
			return monitoring.BlockedWAF // FEAT-06 shape_block counts with the WAF (contract)
		case strings.HasPrefix(src, "human_check:"):
			return monitoring.Challenged
		}
		return monitoring.BlockedBehaviour
	}
	if state.decision.Outcome == decide.Blocked && !state.forwarded {
		return monitoring.BlockedWAF
	}
	return monitoring.Forwarded
}

// RecordPanic counts a request whose handler panicked and was answered 503
// by the Caddy adapter (fail_closed_by.panic). website is that of the site block.
func (g *Gate) RecordPanic(r *http.Request, website string) {
	if m := g.mods.Load().Monitoring; m != nil {
		m.Record(monitoring.Request{R: r, Website: g.websiteOf(r, website), Class: monitoring.FailPanic, Status: http.StatusServiceUnavailable})
	}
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

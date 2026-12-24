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
func (g *Gate) record(r *http.Request, ri *reqInfo, dur time.Duration, emitted bool) {
	q := monitoring.Request{R: r, Website: ri.facts.Website, Status: ri.status, BytesIn: ri.body.n, BytesOut: ri.sw.bytes, Total: dur, UpstreamDur: ri.upstreamDur,
		Client: ri.facts.Client, Country: ri.facts.Geo.Country, ASN: ri.facts.Geo.ASN, ASOrg: ri.facts.Geo.ASOrg, NetClass: ri.facts.Geo.NetClass}
	if q.Status == 0 {
		q.Status = http.StatusOK
	}
	q.Class = classOf(ri)
	q.WaitingPage = ri.waiting
	if q.Class == monitoring.Forwarded {
		q.WouldBlock = ri.decision.Outcome == decide.WouldBlock
		q.WouldRL = ri.wouldRL
		q.Upstream = ri.sw.upstream
	}
	// A would_block of the crawler policy alone is no WAF detection (FEAT-07).
	q.Detection = q.Class == monitoring.BlockedWAF || q.WouldBlock && !ri.crawlerOnly
	q.Crawler = ri.crawlerOnly || ri.crawler == crawlerBlocked
	if q.Detection {
		q.Rules = distinct(ri.found.RuleKeys)
	}
	// request ring (FEAT-11).
	q.Start = ri.facts.Start
	if emitted {
		q.EventID = ri.facts.EventID
	}
	q.Score, q.RingRules = ri.found.Score, ri.found.TopRules
	for q.NRingRules < uint8(len(q.RingRules)) && q.RingRules[q.NRingRules] != "" {
		q.NRingRules++
	}
	if ri.decision.Outcome == decide.WouldBlock {
		q.WBReason = ri.decision.WouldBlockReason
	}
	// Pin the visitor's context: a request that drew its own incident, or
	// an alert with an event (observe mode, false positive review).
	q.Pin = emitted && (ri.incident != "" && !ri.joined && !ri.stopped || q.WouldBlock && !ri.crawlerOnly)
	q.Timed = ri.timed
	q.Rechecked = ri.rechecked
	ri.mods.Monitoring.Record(q)
}

func classOf(ri *reqInfo) monitoring.Class {
	if l := ri.limit; l != nil {
		switch l {
		case hard_limits.ErrBusy:
			return monitoring.FailBusy
		case hard_limits.ErrBodyBusy, hard_limits.ErrBodyShareBusy, hard_limits.ErrBodyWaitShareBusy, hard_limits.ErrRequestBusy, hard_limits.ErrRequestShareBusy:
			return monitoring.FailBodyBusy
		case hard_limits.ErrTimeout:
			if ri.notReady {
				return monitoring.FailNotReady
			}
			return monitoring.FailTimeout
		}
		return monitoring.RejectedLimit
	}
	if ri.crawler == crawlerBlocked {
		return monitoring.BlockedCrawler
	}
	if ri.stopped {
		src := ""
		if len(ri.decision.Sources) > 0 {
			src = ri.decision.Sources[0]
		}
		switch {
		case ri.status == http.StatusTooManyRequests:
			return monitoring.RateLimited
		case strings.HasPrefix(src, "distributed:shape"):
			return monitoring.BlockedWAF // FEAT-06 shape_block counts with the WAF (contract)
		case strings.HasPrefix(src, "human_check:"):
			return monitoring.Challenged
		}
		return monitoring.BlockedBehaviour
	}
	if ri.decision.Outcome == decide.Blocked && !ri.forwarded {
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

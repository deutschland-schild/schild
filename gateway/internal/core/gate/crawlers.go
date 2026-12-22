package gate

import (
	"io"
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// Crawler control (FEAT-07): the crawler policy of the request's website,
// which the module schild.crawlers keeps. A request whose User-Agent names a
// crawler the policy blocks is answered 403 before behaviour, admission and
// the WAF; in observe mode, or from an allowlisted address, it goes on and is
// recorded as would_block. No incident: its event is sampled like a rate
// limit.

// States of reqInfo.crawler.
const (
	crawlerNone uint8 = iota
	crawlerWould
	crawlerBlocked
)

// crawlerBody is the answer to a blocked crawler: short, plain, for a
// machine.
const crawlerBody = "This website does not allow this crawler.\n"

// crawlerStop applies the crawler policy of the request's website and
// reports whether it answered the request. Without a policy that blocks
// something it costs one map lookup.
func (g *Gate) crawlerStop(w http.ResponseWriter, r *http.Request, ri *reqInfo) bool {
	policy := ri.mods.Crawlers.CrawlerPolicy(g.reqSite(r, ri))
	if policy == nil {
		return false
	}
	id := g.crawlerBotID(r.UserAgent(), ri)
	sources := policy.Match(id, ri.client.IP)
	if sources == nil {
		return false
	}
	ri.crawlerSources = sources
	switch {
	case ri.mode == decide.ModeObserve:
		ri.crawler, ri.crawlerReason = crawlerWould, decide.ReasonGatewayObserve
	case ri.allow != "":
		ri.crawler, ri.crawlerReason = crawlerWould, decide.ReasonAllowlist
	default:
		ri.crawler = crawlerBlocked
	}
	if ri.crawler == crawlerWould {
		policy.Count(id, false)
		return false
	}
	policy.Count(id, true)
	ri.stopped = true
	g.drain(w, r, ri)
	ri.status = http.StatusForbidden
	ri.decision = decide.Output{Outcome: decide.Blocked, Status: ri.status, Sources: sources}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(ri.status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, crawlerBody)
	}
	g.finish(r, ri)
	return true
}

// crawlerBotID is the catalogue entry a User-Agent names: from the
// monitor's UA cache when monitoring is on (the record then hits the same
// slot), else from the cache of crawler control.
func (g *Gate) crawlerBotID(ua string, ri *reqInfo) uint16 {
	if g.Monitor != nil {
		return g.Monitor.BotID(ua)
	}
	return ri.mods.Crawlers.BotID(ua)
}

// reqSite is the website of the request, looked up once for the access
// lock, crawler control and the settings of the website (in ingress mode
// the website of the Caddy route, FEAT-04).
func (g *Gate) reqSite(r *http.Request, ri *reqInfo) string {
	if !ri.siteKnown {
		ri.site, ri.siteKnown = g.websiteOf(r.Host), true
	}
	return ri.site
}

// crawlerOutcome turns a request a crawler rule would have blocked into
// would_block when nothing else decided more (FEAT-07). It reports whether the
// outcome is the crawler rule's alone: such a request is no WAF detection,
// pins no context and is sampled like an unremarkable one.
func crawlerOutcome(ri *reqInfo) bool {
	if ri.crawler != crawlerWould || ri.decision.Outcome != decide.Passed {
		return false
	}
	ri.decision.Outcome = decide.WouldBlock
	ri.decision.WouldBlockReason = ri.crawlerReason
	ri.decision.Sources = ri.crawlerSources
	return true
}

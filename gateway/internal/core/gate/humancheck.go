package gate

import (
	"net/http"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

const humanCheckSource = "human_check"

// isGoodBotCategory reports whether a verified catalogue bot category should
// bypass browser verification (contracts/human-check.md §2.3).
func isGoodBotCategory(cat uint8) bool {
	if int(cat) >= len(cm.BotCategories) {
		return false
	}
	switch cm.BotCategories[cat] {
	case "search_engine", "monitoring", "preview_social", "feed_reader":
		return true
	}
	return false
}

// humanCheckEndpoint handles POST {prefix}verify and POST {prefix}continue
// before behaviour/WAF so browsers submitting a PoW solution always reach it.
func (g *Gate) humanCheckEndpoint(w http.ResponseWriter, r *http.Request, ri *reqInfo) bool {
	action, ok := g.HumanCheck.IsEndpoint(r.URL.Path)
	if !ok {
		return false
	}
	website := g.reqSite(r, ri)
	ri.stopped = true
	ri.status = g.HumanCheck.HandleEndpoint(w, r, website, ri.client.IP, action, ri.start)
	ri.decision = decide.Output{Outcome: decide.Passed, Status: ri.status, Sources: []string{humanCheckSource + ":" + action}}
	g.finish(r, ri)
	return true
}

// humanCheckStop evaluates the website's browser verification / Under Attack
// policy (ADR-0017 v1_cut) and serves the "Kurze Prüfung" interstitial when needed.
// Any internal error fails open so visitors are never locked out.
func (g *Gate) humanCheckStop(w http.ResponseWriter, r *http.Request, ri *reqInfo, bv behaviour.Verdict) bool {
	website := g.reqSite(r, ri)
	sharedClass := ri.geo.NetClass == "cgnat" || ri.geo.NetClass == "mobile" || ri.geo.NetClass == "tor"
	goodBot := false
	if ip := ri.client.IP.Unmap(); ip.IsValid() {
		if ua := r.UserAgent(); ua != "" {
			if g.Monitor != nil {
				bi := g.Monitor.ClassifyBot(ua, ip)
				goodBot = bi.ID != 0 && bi.Verification == bots.VerVerified && isGoodBotCategory(bi.Category)
			} else if g.Crawlers != nil && g.Crawlers.Engine() != nil {
				if id, cat := g.Crawlers.Engine().MatchUA(ua); id != 0 {
					goodBot = g.Crawlers.Engine().Verify(id, ip) == bots.VerVerified && isGoodBotCategory(uint8(cat))
				}
			}
		}
	}
	sig := humancheck.RequestSignals{
		GoodBot:            goodBot,
		Allowlisted:        ri.allow != "",
		SharedScenarioHit:  sharedClass && (bv.WouldRateLimit || bv.Scenario != ""),
		AggressiveCrawlHit: bv.Scenario == "aggressive_crawl",
		DistributedWave:    bv.WaveID != "",
	}
	v, active := g.HumanCheck.Check(r, website, ri.client.IP, sig, ri.start)
	if !active {
		return false
	}
	if v.Result.Answer == hc.AnswerPass {
		if v.HadCookie {
			humancheck.StripCookie(r)
		}
		return false
	}
	if !g.HumanCheck.ServeInterstitial(w, r, v, website, ri.start) {
		return false // fail-open on internal error
	}
	ri.stopped = true
	g.drain(w, r, ri)
	ri.status = v.Result.Status
	ri.decision = decide.Output{Outcome: decide.Blocked, Status: v.Result.Status, Sources: []string{humanCheckSource + ":" + v.Result.Reason}}
	g.finish(r, ri)
	return true
}

package gate

import (
	"net/http"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// humanCheckSource begins the source of every answer of the module.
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
	a := ri.mods.HumanCheck.Endpoint(r, g.guardRequest(r, ri))
	if a == nil {
		return false
	}
	ri.stopped = true
	ri.status = a.Write(w, r)
	ri.decision = decide.Output{Outcome: decide.Passed, Status: ri.status, Sources: []string{a.Source}}
	g.finish(r, ri)
	return true
}

// humanCheckStop tells the module what the gate knows of the request and serves
// the "Kurze Prüfung" interstitial when the module wants one (ADR-0017 v1_cut).
func (g *Gate) humanCheckStop(w http.ResponseWriter, r *http.Request, ri *reqInfo) bool {
	sharedClass := ri.facts.Geo.NetClass == "cgnat" || ri.facts.Geo.NetClass == "mobile" || ri.facts.Geo.NetClass == "tor"
	a := ri.mods.HumanCheck.Challenge(r, humancheck.HumanCheckRequest{
		GuardRequest:      g.guardRequest(r, ri),
		GoodBot:           g.goodBot(r, ri),
		SharedScenarioHit: sharedClass && ri.wouldRL,
	})
	if a == nil {
		return false
	}
	ri.stopped = true
	ri.status = a.Write(w, r)
	g.drain(w, r, ri)
	ri.decision = decide.Output{Outcome: decide.Blocked, Status: ri.status, Sources: []string{a.Source}}
	g.finish(r, ri)
	return true
}

// goodBot reports whether a verified bot of a good category asks.
func (g *Gate) goodBot(r *http.Request, ri *reqInfo) bool {
	ip, ua := ri.facts.Client.Unmap(), r.UserAgent()
	if !ip.IsValid() || ua == "" {
		return false
	}
	known := ri.mods.Bots
	if known == nil {
		return false
	}
	id, cat := known.MatchUA(ua)
	return id != 0 && known.Verify(id, ip) == bots.BotVerified && isGoodBotCategory(uint8(cat))
}

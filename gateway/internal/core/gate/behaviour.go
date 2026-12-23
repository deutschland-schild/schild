package gate

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// behaviourRequest is what the gate tells of a request to the module with the
// behaviour rules.
func (g *Gate) behaviourRequest(r *http.Request, ri *reqInfo) behaviour.BehaviourRequest {
	proxies := g.settings.Load().Resolver
	q := behaviour.BehaviourRequest{GuardRequest: g.guardRequest(r, ri), OwnOfWebsite: ri.allowWebsite, Attribution: ri.client.Attribution, Geo: ri.geo}
	ip, ua := ri.client.IP.Unmap(), r.UserAgent()
	if proxies != nil {
		q.ClientIsProxy = proxies.Trusted(ip)
		q.PeerIsProxy = ri.client.Peer.IsValid() && proxies.Trusted(ri.client.Peer)
	}
	if ua == "" {
		return q
	}
	if known := ri.mods.Bots; known != nil {
		if id, _ := known.MatchUA(ua); id != 0 {
			q.FalseBot = known.Verify(id, ip) == bots.BotMismatch
		}
	}
	return q
}

// stopFor stops a request the way a module wants it.
func (g *Gate) stopFor(w http.ResponseWriter, r *http.Request, ri *reqInfo, no *modules.Refusal) {
	ri.stopped = true
	g.drain(w, r, ri)
	ri.incident = no.Incident
	ri.status = no.Write(w, r)
	ri.decision = decide.Output{Outcome: decide.Blocked, Status: ri.status, Sources: []string{no.Reason}}
	g.finish(r, ri)
}

// wafRuleIDs are the rules with blocking intent of this request for
// waf_repeat: CRS rules that added anomaly points and local rules; a CrowdSec
// Hub rule only when it really blocked
// (crowdsec.Effect.CountsAsHit, FEAT-02), so a rule in Erkannt can never lead to a
// block indirectly. CRS scoring rules (949xxx, 959xxx, 980xxx),
// schild's internal limit rules and local exceptions (ctl:, allow or nolog
// rules such as the runbook's Livewire and login exceptions; ADR-0014
// measurement, finding 3b) do not count.
func wafRuleIDs(ri *reqInfo) []int {
	a := ri.analysis
	if a == nil || ri.limit != nil {
		return nil
	}
	var out []int
	for _, m := range a.Matches {
		if (m.ID >= 949000 && m.ID < 950000) || (m.ID >= 959000 && m.ID < 960000) || (m.ID >= 980000 && m.ID < 981000) {
			continue
		}
		switch {
		case !m.Counts:
		case m.Source == waf.SourceCRS && m.Points > 0, m.Source == waf.SourceLocal && !m.Exception, m.Source == waf.SourceCrowdsec:
			out = append(out, m.ID)
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

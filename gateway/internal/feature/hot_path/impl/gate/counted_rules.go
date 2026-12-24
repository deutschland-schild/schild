package gate

import "github.com/deutschland-schild/schild/gateway/internal/feature/waf"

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

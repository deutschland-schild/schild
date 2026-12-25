package request_inspection

import (
	"strconv"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// CrowdsecSource is the decision source of a crowdsec rule (incidents,
// exceptions).
func CrowdsecSource(baseID int) decisions.Source {
	return decisions.CrowdSec(strconv.Itoa(baseID))
}

// applyRules says what every matched repository does on this request
// (contract/rules, ADR-0004): the CRS by its anomaly score, local rules when one of
// them blocks, every crowdsec rule on its own. A crowdsec rule without effect
// leaves the analysis: it does not count for anything. Only a match that may
// block feeds behaviour counters (Match.Counts); a repository in detect never
// blocks, also not indirectly. The CRS score was computed before and stays.
func (s *Inspector) applyRules(a *waf.Analysis, facts hot_path.RequestFacts) (hits []decide.Hit) {
	q := rules.Request{Allow: facts.Allowlist.Level}
	act := func(src decisions.Source, r rules.Rule) rules.Action {
		q.Excepted = s.rules.Released(facts.Client, src, facts.Start)
		x := rules.Apply(r, q)
		if x.Action != rules.VerdictNone {
			hits = append(hits, decide.Hit{Source: src, Action: x.Action, WouldBlockReason: x.WouldBlockReason})
		}
		return x
	}
	// The website of the request: a repository has the state the website
	// sets, else the one of the gateway (FEAT-02, FEAT-04).
	effect := func(repository rules.Repository, id int) rules.Rule {
		return s.rules.Effect(facts.Website, repository, id, facts.Mode, facts.Start)
	}
	crs, local := effect(rules.RepoCRS, 0), effect(rules.RepoLocal, 0)
	// Off on this website: the request reads as on a gateway that has not
	// loaded the rules of the repository: no match, no points, no score.
	a.Without(crs.Effect == rules.EffectOff, local.Effect == rules.EffectOff)
	if a.CRSBlock {
		act(decisions.CRS, crs)
	}
	if a.LocalBlock {
		act(decisions.Local, local)
	}
	feeds := func(r rules.Rule) bool { return r.Effect == rules.EffectBlock || r.Effect == rules.EffectWouldBlock }
	kept := a.Matches[:0]
	for _, m := range a.Matches {
		switch m.Source {
		case waf.SourceCrowdsec:
			x := act(CrowdsecSource(m.Hub.BaseID), effect(rules.RepoCrowdsec, m.Hub.BaseID))
			if x.Action == rules.VerdictNone {
				continue
			}
			m.Counts = x.CountsAsHit
		case waf.SourceCRS:
			m.Counts = feeds(crs)
		case waf.SourceLocal:
			m.Counts = feeds(local)
		}
		kept = append(kept, m)
	}
	a.Matches = kept
	return hits
}

// Rule decisions and evaluation budgets of one request: what a matched
// repository does (ADR-0004), the estimate and budget of a phase, and the answer
// of a phase that did not finish.

package gate

import (
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/decide"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/waf"
)

// CrowdsecSource is the decision source of a crowdsec rule (incidents,
// exceptions).
func CrowdsecSource(baseID int) string { return rules.RepoCrowdsec + ":" + strconv.Itoa(baseID) }

// effect is what a rule of repository does now; without repositories (tests)
// crs and local block in their mode and a crowdsec rule only detects.
func (g *Gate) effect(website, repository string, id int, mode string, now time.Time) rules.Rule {
	if g.Rules != nil {
		return g.Rules.Effect(website, repository, id, mode, now)
	}
	in := rules.Input{Mode: mode, State: rules.StateBlock, Origin: rules.OriginRelease, Now: now.Unix()}
	if repository == rules.RepoCrowdsec {
		in.State = rules.StateDetect
	}
	return rules.Compute(in)
}

// applyRules decides what every matched repository does on this request
// (contract/rules, ADR-0004): the CRS by its anomaly score, local rules when one of
// them blocks, every crowdsec rule on its own. A crowdsec rule without effect
// leaves the analysis: it does not count for anything. Only a match that may
// block feeds behaviour counters (Match.Counts); a repository in detect never
// blocks, also not indirectly. The CRS score was computed before and stays.
func (g *Gate) applyRules(r *http.Request, ri *reqInfo, set *Settings) {
	a := ri.analysis
	ip := ri.client.IP
	q := rules.Request{Allow: ri.allow}
	act := func(src string, r rules.Rule) rules.Action {
		q.Excepted = g.Exceptions.Has(ip, src, ri.start)
		x := rules.Apply(r, q)
		if x.Action != rules.ActionNone {
			ri.hits = append(ri.hits, decide.Hit{Source: src, Action: x.Action, WouldBlockReason: x.WouldBlockReason})
		}
		return x
	}
	// The website of the request: a repository has the state the website
	// sets, else the one of the gateway (FEAT-02, FEAT-04).
	website := g.reqSite(r, ri)
	crs := g.effect(website, rules.RepoCRS, 0, set.Mode, ri.start)
	local := g.effect(website, rules.RepoLocal, 0, set.Mode, ri.start)
	// Off on this website: the request reads as on a gateway that has not
	// loaded the rules of the repository: no match, no points, no score.
	a.Without(crs.Effect == rules.EffectOff, local.Effect == rules.EffectOff)
	if a.CRSBlock {
		act("crs", crs)
	}
	if a.LocalBlock {
		act("local", local)
	}
	feeds := func(r rules.Rule) bool { return r.Effect == rules.EffectBlock || r.Effect == rules.EffectWouldBlock }
	kept := a.Matches[:0]
	for _, m := range a.Matches {
		switch m.Source {
		case waf.SourceCrowdsec:
			x := act(CrowdsecSource(m.Hub.BaseID), g.effect(website, rules.RepoCrowdsec, m.Hub.BaseID, set.Mode, ri.start))
			if x.Action == rules.ActionNone {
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
}

// cost estimates one evaluation phase and keys it to the client.
func (g *Gate) cost(l EvalLimits, s Shape, ri *reqInfo) Cost {
	c := l.Estimate(s)
	c.Client, c.Net = clientKey(ri.client.IP), netKey(ri.client.IP)
	c.Shared = ri.geo.NetClass == "cgnat" || ri.geo.NetClass == "mobile"
	return c
}

// clientKey is the address for IPv4 and the /64 for IPv6 ("" without one).
func clientKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}

// netKey is the /48 of an IPv6 address ("" otherwise). It cannot collide with
// clientKey: that is a /64 or an IPv4 address.
func netKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ""
	}
	p, _ := ip.Prefix(48)
	return p.String()
}

// bodyBudget is the evaluation budget of a request: eval_timeout, plus
// BodyAllowance per KiB of body the rules read as text, at most MaxBudget
// (never less than eval_timeout). CRS cost grows with the text it reads
// (about 3 ms per KiB on the measurement machine), so with a fixed second a
// harmless 388 KB form was answered 503 every time (ADR-0014 re-measurement,
// finding 4). Such bodies run on the heavy slots within the memory budget,
// so the longer budget never takes slots from ordinary requests. A body the
// rules cannot finish within MaxBudget is answered 503 (waf_timeout) as
// before: never passed uninspected.
func bodyBudget(l EvalLimits, base time.Duration, s Shape) time.Duration {
	text := s.textBytes()
	if text <= 0 {
		return base
	}
	b := base + time.Duration(text>>10)*l.BodyAllowance
	return max(base, min(b, l.MaxBudget))
}

// evalFailed answers a phase that did not finish: 503 + Retry-After, never
// passed. After a timeout the background goroutine owns the transaction.
func (g *Gate) evalFailed(w http.ResponseWriter, r *http.Request, ri *reqInfo, res evalResult, owned *bool) {
	switch res {
	case evalTimedOut:
		*owned = false
		ri.limit = waf.ErrTimeout
	case evalBusy:
		ri.limit = waf.ErrBusy
	default:
		ri.limit = waf.ErrTimeout
	}
	g.block(w, r, ri)
}

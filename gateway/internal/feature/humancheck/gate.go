package humancheck

import (
	"net/http"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

var _ modules.HumanCheck = (*HumanCheckState)(nil)

const source = "human_check:"

// Endpoint answers POST {prefix}verify and POST {prefix}continue.
func (g *HumanCheckState) Endpoint(r *http.Request, q modules.GuardRequest) *modules.GuardAnswer {
	action, ok := g.IsEndpoint(r.URL.Path)
	if !ok {
		return nil
	}
	return &modules.GuardAnswer{Source: source + action, Endpoint: true, Write: func(w http.ResponseWriter, r *http.Request) int {
		return g.HandleEndpoint(w, r, q.Website, q.Client, action, q.Time)
	}}
}

// Challenge evaluates the website's browser verification / Under Attack policy
// (ADR-0017 v1_cut) and returns the "Kurze Prüfung" interstitial when needed. A
// request that passes loses the clearance cookie. Any internal error fails open
// so visitors are never locked out.
func (g *HumanCheckState) Challenge(r *http.Request, q modules.HumanCheckRequest) *modules.GuardAnswer {
	v, active := g.Check(r, q)
	if !active {
		return nil
	}
	if v.Result.Answer == hc.AnswerPass {
		if v.HadCookie {
			StripCookie(r)
		}
		return nil
	}
	page, ok := g.interstitial(r, v, q.Website, q.Time)
	if !ok {
		return nil
	}
	status := v.Result.Status
	return &modules.GuardAnswer{Source: source + v.Result.Reason, Write: func(w http.ResponseWriter, r *http.Request) int {
		writeInterstitial(w, r, page)
		return status
	}}
}

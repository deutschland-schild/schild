package gate

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// guarded asks the modules that answer requests themselves and reports whether
// one did. Like a rate limit such an answer is no incident and its event is
// sampled.
func (g *Gate) guarded(w http.ResponseWriter, r *http.Request, ri *reqInfo) bool {
	for _, m := range ri.mods.Guards {
		a := m.Guard(r, g.guardRequest(r, ri))
		if a == nil {
			continue
		}
		ri.stopped = true
		outcome := decide.Passed
		if !a.Endpoint {
			outcome = decide.Blocked
			g.drain(w, r, ri)
		}
		ri.status = a.Write(w, r)
		ri.decision = decide.Output{Outcome: outcome, Status: ri.status, Sources: []string{a.Source}}
		g.finish(r, ri)
		return true
	}
	return false
}

// guardRequest is what the gate tells a module of a request.
func (g *Gate) guardRequest(r *http.Request, ri *reqInfo) modules.GuardRequest {
	return modules.GuardRequest{Website: ri.facts.Website, Client: ri.facts.Client, Own: ri.facts.FromOwnAddress(), Time: ri.facts.Start}
}

package gate

import (
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/storage"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// drawIncident sets the incident number of a request blocked by the WAF or
// a request limit (ADR-0011 aggregation). Without a client address the request
// gets its own incident.
func (g *Gate) drawIncident(state *requestState) {
	ck := clientip.ClientKey(state.Facts.Client)
	if ck == "" || g.Events == nil {
		state.Incident = events.NewIncident()
		return
	}
	limit := ""
	var rules []string
	if state.limit != nil {
		limit = state.limit.Code
	} else {
		rules = state.WAFBlockingRules
	}
	state.incidentKey = event_log.IncidentKey{Client: ck, Rule: storage.RuleKey(rules, limit)}
	state.Incident, state.IncidentJoined = g.Events.DrawIncident(state.incidentKey, state.Facts.Start)
}

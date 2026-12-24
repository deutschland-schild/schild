package gate

import (
	"github.com/deutschland-schild/schild/contract/events"
)

// drawIncident sets the incident number of a request blocked by the WAF or
// a request limit (ADR-0011 aggregation).
func (g *Gate) drawIncident(state *requestState) {
	switch {
	case g.Events == nil:
		state.Incident = events.NewIncident()
	case state.limit != nil:
		state.Incident, state.IncidentJoined = g.Events.DrawIncident(state.Facts.Client, nil, state.limit.Code, state.Facts.Start)
	default:
		state.Incident, state.IncidentJoined = g.Events.DrawIncident(state.Facts.Client, state.WAFBlockingRules, "", state.Facts.Start)
	}
}

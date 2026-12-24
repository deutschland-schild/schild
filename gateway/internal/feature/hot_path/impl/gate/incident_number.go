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
func (g *Gate) drawIncident(ri *reqInfo) {
	ck := clientip.ClientKey(ri.facts.Client)
	if ck == "" || g.Events == nil {
		ri.incident = events.NewIncident()
		return
	}
	limit := ""
	var rules []string
	if ri.limit != nil {
		limit = ri.limit.Code
	} else {
		rules = ri.found.BlockingRules
	}
	ri.incidentKey = event_log.IncidentKey{Client: ck, Rule: storage.RuleKey(rules, limit)}
	ri.incident, ri.joined = g.Events.DrawIncident(ri.incidentKey, ri.facts.Start)
}

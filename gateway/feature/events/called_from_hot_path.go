package events

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
)

// CalledFromHotPath is what the hot path asks of the module while a request is on its way. At
// the end the module learns by itself what became of the request (hot_path.FinishedStage).
type CalledFromHotPath interface {
	// DrawIncident returns the number of the incident of a request that was blocked at that
	// time, by these rules or by a limit. For a minute the requests of one client (an IPv4
	// address, a /64 of IPv6) with the same rules or limit share one number (ADR-0011). joined
	// says that the request has the number of one before it: it is counted there already, and
	// its incident must not be queued. A client nobody knows shares its number with none.
	DrawIncident(client netip.Addr, rules []string, limitCode string, at time.Time) (number decisions.Incident, joined bool)
}

// NoEvents stands for the module in a build without it. A visitor who was blocked gets a
// number, and nothing is stored under it.
var NoEvents CalledFromHotPath = noEventLog{}

func (noEventLog) DrawIncident(netip.Addr, []string, string, time.Time) (number decisions.Incident, joined bool) {
	return decisions.NewIncident(), false
}

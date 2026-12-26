package monitoring

import (
	"net/http"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
)

// Monitor are the numbers of this gateway and, in a group, what it holds of the
// others.
type Monitor interface {
	// Nodes returns the history of one node by its id, or of every node of the
	// group for "" and "all". Group is the latter.
	Nodes(id string) (NodeView, error)
	Group() NodeView

	// What follows is of this gateway alone and comes from memory.

	// Started is the start the counting began with. Restarts are the starts of
	// schild in [from, to), Gaps the first max stretches without numbers.
	Started() time.Time
	Restarts(from, to time.Time) []time.Time
	Gaps(from, to, now time.Time, max int) []Gap
	Now(site string, now time.Time) (MonitoringNow, error)
	// Site returns the numbers of a website by its id. websites.OtherSite is the sum of
	// those that are not Tracked: the first websites have numbers of their own.
	Site(id string, now time.Time) SiteNumbers
	Tracked(id string) bool
	ServerHints(now time.Time) []cm.HealthHint
	// GroupSitesNow is the last minute of every website over the group, by id;
	// nil on a single gateway, where Site has it.
	GroupSitesNow(now time.Time) map[string]*TrafficNow

	// ServeRoutes registers the operations of the monitoring under prefix.
	ServeRoutes(handle func(pattern string, h http.HandlerFunc), prefix string)
	// FilterUnavailableText explains ErrFilterUnavailable to a person.
	FilterUnavailableText() string
}

// paths are the operations of the monitoring, the same in the dashboard API and
// the agent API.
var paths = []string{"/monitoring/now", "/monitoring/stream", "/monitoring/series", "/monitoring/traffic/breakdown", "/monitoring/server",
	"/monitoring/catalogue", "/monitoring/buckets"}

// Routes registers the operations under prefix ("/api/v0" or "/agent/v0"); the
// caller authenticates. Without a monitor (nil) they answer 409 monitoring_off.
func Routes(m Monitor, handle func(pattern string, h http.HandlerFunc), prefix string) {
	if m != nil {
		m.ServeRoutes(handle, prefix)
		return
	}
	for _, path := range paths {
		handle("GET "+prefix+path, func(w http.ResponseWriter, _ *http.Request) {
			problem.Write(w, http.StatusConflict, "monitoring_off", "Die Auslastungsanzeige ist ausgeschaltet (monitoring.enabled: false).")
		})
	}
}

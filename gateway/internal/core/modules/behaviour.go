package modules

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// What the gate and the app know of the module with the behaviour rules, the rate
// limits and the blocks of clients (FEAT-04 to FEAT-06). What other features ask
// it lies in feature/behaviour.
//
// The gate meets it three times in a request: before the WAF, when the body is
// read, and when the request is over. What the module has to remember between
// these lies in the WatchedRequest, not in the gate.

// Refusal is how a module stops a request. The gate does the rest: the body,
// the log, the counters.
type Refusal struct {
	// Reason names the cause as a source of the decision:
	// "behaviour:login_bruteforce", "ratelimit:contact".
	Reason string
	// Incident is the number on the page, "" for none.
	Incident string
	// Write writes the page and returns its status.
	Write func(w http.ResponseWriter, r *http.Request) int
}

// TakesSettings is a module that prepares the settings instead of reading
// SchildCore.Config at each use.
type TakesSettings interface {
	// UseSettings is called with the settings of the config before the module
	// gets its first request, and after each change in the dashboard. All
	// modules of the config are there to be found by then.
	UseSettings(ctx context.Context, s Settings)
}

// Settings are the settings in force, and what is no part of schild.yaml.
type Settings struct {
	*config.Site
	// DashboardLimits are those of Behaviour.RateLimits made in the dashboard.
	DashboardLimits []config.RateLimit
	// InstalledAt is the first start of the data directory, zero when unknown.
	InstalledAt time.Time
}

// ReleasedClients are the clients the operator released for a time.
type ReleasedClients interface {
	// Has: ip is released from source ("behaviour", "ratelimit:contact").
	Has(ip netip.Addr, source string, now time.Time) bool
	// Any: at least one client is.
	Any() bool
}

// ForBehaviour is what the gate does for the module. TEMPORARY: until the
// incidents and the releases are a part of the core of their own.
type ForBehaviour struct {
	Released ReleasedClients
	// Incident stores an incident in the background.
	Incident func(*store.Incident)
}

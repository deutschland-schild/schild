package hot_path

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// HotPath is the service of the module, as the core asks for it. The core finds it with
// modules.FindRequired, so a build without the module is refused: nothing would check the
// requests.
type HotPath interface {
	modules.SchildService
	// TakeOver is called when the config of this service comes into force, after every
	// service got its settings. The requests that come from then on meet the modules of
	// this config. One that is on its way keeps those it began with.
	TakeOver()

	// Loaded reports whether requests can be inspected: there are rules, or the operator
	// wants none.
	Loaded() bool
	// Ready is Loaded, and in a group this gateway is in service.
	Ready() bool

	// MemoryLimit is the memory limit of the process in bytes, 0 without one. It is set
	// before the first Connect and stays.
	MemoryLimit() int64
	// RequestCounts are the requests of the last 24 hours, as far as this process runs.
	RequestCounts(now time.Time) RequestCounts
	// ProxyMissing: requests come through a proxy that ingress.trusted_proxies does not
	// name (FEAT-01).
	ProxyMissing(now time.Time) bool
}

// RequestCounts are numbers of requests by what became of them.
type RequestCounts struct {
	Requests int64
	// Inspected: the rules saw them, whether they came to a result or not.
	Inspected  int64
	Blocked    int64
	WouldBlock int64
	// Incidents are the numbers that visitors got on a block page, but each one once.
	Incidents int64

	// The same for each of the 24 hours, the oldest first. The last one ends now.
	RequestsByHour   []int64
	BlockedByHour    []int64
	WouldBlockByHour []int64
}

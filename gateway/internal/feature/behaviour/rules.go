package behaviour

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// Rules are the scenarios, rate limits and waves as the dashboard
// shows them. TEMPORARY: until the module brings its own routes to the
// dashboard, like the other modules.
type Rules interface {
	Rules() RulesInForce
	Settings() SettingsInForce
	// ReleasedSince: the operator released the client after t.
	ReleasedSince(client netip.Addr, t time.Time) bool
	// Wave returns a wave this gateway remembers. EndWave ends its response;
	// active is false when none ran.
	Wave(id string) (Wave, bool)
	EndWave(id string) (w Wave, known, active bool)
	// TryLimit counts what a limit would have done to past requests.
	TryLimit(l config.RateLimit) (LimitTrial, error)
}

// LimitTrial runs the requests through the limit and returns how many it is
// about, how many were over it, and from how many clients.
type LimitTrial func(requests func(yield func(t time.Time, ip netip.Addr, method, host, path string) bool)) (matching, over, clients int)

// RulesInForce are the settings that act now, with the counts of the last 24
// hours.
type RulesInForce struct {
	// LearningUntil: until then the scenarios only observe. Zero: the first start
	// is unknown, and they go on learning.
	LearningUntil time.Time
	Scenarios     []ScenarioInForce
	Limits        []LimitInForce
	Detectors     []DetectorInForce
}

// ScenarioInForce is a scenario. EffectiveMode differs from Mode while the
// gateway only observes.
type ScenarioInForce struct {
	ID, Mode, EffectiveMode         string
	Thresholds, Defaults            config.Thresholds
	Hits, WouldBlock, BlocksRunning int
}

// LimitInForce is a rate limit.
type LimitInForce struct {
	config.RateLimit
	Source      string // preset, config or dashboard
	Preset      string
	Recommended string // the mode the preset recommends
	// Matched are the requests it is about, Exceeded those over it, Clients who
	// sent these.
	Matched, Exceeded, Clients int
}

// DetectorInForce is a detector of distributed attacks.
type DetectorInForce struct {
	ID, Mode, EffectiveMode string
	Thresholds, Defaults    config.DetectorThresholds
	Waves                   int
}

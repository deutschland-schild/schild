package dashboard

import (
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
)

// The behaviour engine of the gateway (FEAT-05, FEAT-06) is reached through
// this consumer-side interface: the dashboard names the behaviour it reads
// and asks for, not the implementation type. internal/app wires the engine
// (concrete implementation) into the dashboard; the interface keeps the
// boundary free of imports from internal/feature/*.

// BehaviourAPI is the part of the behaviour engine the dashboard reads and
// changes. *behaviour.Engine in internal/feature/behaviour implements it.
type BehaviourAPI interface {
	// Blocks.
	ActiveBlock(ip netip.Addr) (BehaviourBlockInfo, bool)
	SetAgentBlock(a BehaviourAgentBlock) (BehaviourBlockInfo, bool)
	NewIncident() string
	LiftIncident(incident string) bool
	IncidentRunning(incident string) bool
	IncidentKey(incident string) (BehaviourKey, bool)
	ReleasedSince(ip netip.Addr, t time.Time) bool
	ReleaseIncidents(ip netip.Addr) (int, []string)
	Forget(ip netip.Addr) int
	RunningBlocks() []BehaviourRunningBlock

	// Scenario settings and counters.
	Limits() []*BehaviourLimit
	LimitMatched24h(id string) int
	LimitCounts24h(id string) (exceeded, clients int)
	LearnUntil() time.Time
	Mode(id string) string
	EffectiveMode(id string) string
	Thresholds(id string) config.Thresholds
	Counts24h(scenario string) (hits, would int)
	ActiveBlocks() map[string]int

	// Distributed detectors (FEAT-06).
	WaveByID(id string) (BehaviourWave, bool)
	EndWave(id string) (w BehaviourWave, ok, active bool)
	DistributedMode(id string) (mode, effective string)
	DistributedThresholds(id string) config.DetectorThresholds
	Waves24h(detector string) int
}

// BehaviourDefaults are the built-in defaults the dashboard shows next to
// the effective setting.
type BehaviourDefaults struct {
	Scenarios   map[string]config.Thresholds
	Distributed map[string]config.DetectorThresholds
}

// CompiledLimit is a rate limit compiled outside the engine for the dry run
// (POST /behaviour/rate-limits/dry-run).
type CompiledLimit interface {
	DryRun(reqs func(yield func(t time.Time, ip netip.Addr, method, host, path string) bool)) (matching, over, clients int)
}

// The DTOs below mirror the types of internal/feature/behaviour that the
// dashboard reads. internal/app converts at the boundary.

// BlockInfo is the running block of one client key.
type BehaviourBlockInfo struct {
	Scenario  string
	Since     time.Time
	Until     time.Time
	Level     int
	Incident  string
	EventID   string
	NetClass  string
	Duration  time.Duration
	Persisted bool
	Taken     bool
}

// AgentBlock is a block set through the agent API or by hand.
type BehaviourAgentBlock struct {
	IP       netip.Addr
	TokenID  string
	Source   string
	NetClass string
	Duration time.Duration
	Incident string
	EventID  string
	Time     time.Time
}

// RunningBlock is one address block that runs (FEAT-10).
type BehaviourRunningBlock struct {
	Key BehaviourKey
	BehaviourBlockInfo
}

// Key is the client key of the behaviour counters: the IPv4 address or the
// IPv6 /64.
type BehaviourKey = netip.Prefix

// Limit is a compiled rate limit.
type BehaviourLimit struct {
	config.RateLimit
	Source      string
	Preset      string
	Recommended string
}

// Wave is one distributed attack wave (FEAT-06).
type BehaviourWave struct {
	ID, Detector, Host, Route, Response string
	Mode, Action, Reason                string
	Started, Until, Ended               time.Time
	EndReason                           string
	Senders, Count, Threshold, WindowS  int
	Baseline                            float64
	Fingerprint, FPKind                 string
	UserAgents                          int
	RequestSig                          string
	WAFRules                            []int
	Stopped                             int
	Incident                            string
}

// Active reports whether the response is enforced at t.
func (w *BehaviourWave) Active(t time.Time) bool {
	return w.Action == config.DistributedRespond && w.Ended.IsZero() && t.Before(w.Until)
}

// Behaviour source and action names (contract/events carries the values;
// they live here so the dashboard does not import feature/behaviour).
const (
	BehaviourActionObserve = "observe"
	BehaviourActionBlock   = "block"

	BehaviourAgentSource     = "agent:"
	BehaviourDashboardSource = "dashboard"

	BehaviourReasonLearning    = "learning"
	BehaviourReasonNetClass    = "net_class"
	BehaviourReasonAllowlisted = "allowlisted"
	BehaviourReasonReleased    = "released"

	BehaviourFPHeaders = "headers"
	BehaviourFPJA4     = "ja4"
)

// BehaviourMaxBlock is the longest block of a data-centre address.
const BehaviourMaxBlock = time.Duration(events.MaxBlockHostingS) * time.Second

// behaviourSource maps the scenario field of a block to its decision
// source.
func behaviourSource(scenario string) string {
	if strings.HasPrefix(scenario, BehaviourAgentSource) || scenario == BehaviourDashboardSource {
		return scenario
	}
	return "behaviour:" + scenario
}

// isBlockSource reports whether a decision source names a block (scenario,
// agent or by hand) rather than a single refused request.
func isBlockSource(source string) bool {
	return strings.HasPrefix(source, "behaviour:") || strings.HasPrefix(source, BehaviourAgentSource) || source == BehaviourDashboardSource
}

// behaviourKeyOf is the client key of addr (the IPv4 address or the IPv6
// /64) and its prefix length.
func behaviourKeyOf(addr netip.Addr) (BehaviourKey, int) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return BehaviourKey{}, 0
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32), 32
	}
	p, _ := addr.WithZone("").Prefix(64)
	return p, 64
}

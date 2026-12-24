package impl

import (
	"context"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// HotPathService is the way of a request in one config:
//
//   - Connect finds the features the gate asks
//   - TakeOver has the gate ask them, in place of those of the config before
//   - the handler and the listeners of the config take Gate and Connections
//
// Everything a request changes lies in HotPathState, which outlives a reload.
type HotPathService struct {
	state *HotPathState

	// dependencies
	asks  gate.Modules     // of Connect
	group cluster.HasGroup // of Connect
	store *store.Store     // of Connect, for the incidents

	started bool
}

func NewHotPathService(state *HotPathState) *HotPathService {
	return &HotPathService{state: state, group: cluster.Alone}
}

// Connect finds what the gate asks. TEMPORARY: a feature without a stage is nil when the
// build lacks it (RFC-0174).
func (s *HotPathService) Connect(others modules.Others) error {
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	s.store = found.Database()
	geo, err := modules.FindOrAbsent(others, hot_path.NoGeoStage)
	if err != nil {
		return err
	}
	s.asks.Geo = geo.GeoStage()
	allowlist, err := modules.FindOrAbsent(others, hot_path.NoAllowlistStage)
	if err != nil {
		return err
	}
	s.asks.Allowlist = allowlist.AllowlistStage()
	accessLock, err := modules.FindOrAbsent(others, hot_path.NoAccessLockStage)
	if err != nil {
		return err
	}
	s.asks.AccessLock = accessLock.AccessLockStage()
	crawlers, err := modules.FindOrAbsent(others, hot_path.NoCrawlerStage)
	if err != nil {
		return err
	}
	s.asks.Crawlers = crawlers.CrawlerStage()
	blockedAddresses, err := modules.FindOrAbsent(others, hot_path.NoBlockedAddressesStage)
	if err != nil {
		return err
	}
	s.asks.BlockedAddresses = blockedAddresses.BlockedAddressesStage()
	humanCheck, err := modules.FindOrAbsent(others, hot_path.NoHumanCheckStage)
	if err != nil {
		return err
	}
	s.asks.HumanCheck = humanCheck.HumanCheckStage()
	if s.asks.Behaviour, err = modules.FindOrAbsent[behaviour.Behaviour](others, nil); err != nil {
		return err
	}
	if s.asks.Bots, err = modules.FindOrAbsent[bots.Bots](others, nil); err != nil {
		return err
	}
	if s.asks.WAF, err = modules.FindOrAbsent[waf.Rules](others, nil); err != nil {
		return err
	}
	numbers, err := modules.FindOrAbsent(others, monitoring.NoMonitoring)
	if err != nil {
		return err
	}
	if n := numbers.Numbers(); n != nil { // a nil pointer is no nil interface
		s.asks.Monitoring = n
	}
	with, err := modules.FindOrAbsent(others, metrics.NoMetrics)
	if err != nil {
		return err
	}
	s.state.useMetrics(with.Metrics())
	s.group, err = modules.FindOrAbsent(others, cluster.Alone)
	return err
}

func (*HotPathService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

// StopSlot is after the features, which may still queue an incident.
func (*HotPathService) StopSlot() modules.StopSlot { return modules.StopSlotEvents }

func (s *HotPathService) TakeOver() {
	s.state.inForce.Do(func() {
		// The group is the same through every reload.
		if group := s.group.Group(); group != nil {
			s.state.Gate.InService, s.state.Gate.Leaving = group.InService, group.Leaving
		}
		s.state.Gate.SetReady(true)
	})
	s.state.Gate.UseModules(s.asks)
}

// UseSettings takes the settings a reload may change.
func (s *HotPathService) UseSettings(_ context.Context, settings modules.Settings) {
	next := s.state.Gate.Settings()
	next.Mode = settings.Site.Mode
	s.state.Gate.SetSettings(next)
	s.state.Gate.SetWaitingPage(settings.Site.WaitingPage.On())
}

func (s *HotPathService) Start() {
	s.started = true
	s.state.start(s.store)
}

// Stop also comes for a config that never started: it must not count that one. Requests
// that are on their way still use the gate.
func (s *HotPathService) Stop() {
	if s.started {
		s.started = false
		s.state.stop()
	}
}

// Gate checks the requests of the handler.
func (s *HotPathService) Gate() *gate.Gate { return s.state.Gate }

// Connections bounds the open connections of the listeners.
func (s *HotPathService) Connections() *connlimit.Limiter { return s.state.Connections }

// NetClass is what the limits of connections know of the network of an address.
func (s *HotPathService) NetClass(address netip.Addr) string { return s.state.netClass(address) }

func (s *HotPathService) Loaded() bool { return s.state.Gate.Loaded() }

func (s *HotPathService) Ready() bool { return s.state.Gate.Ready() }

func (s *HotPathService) EvaluationSlots() hot_path.EvaluationSlots {
	limits := s.state.Gate.EvalLimits()
	return hot_path.EvaluationSlots{Running: s.state.Gate.EvalStats().InFlight, Most: limits.MaxConcurrent, QueueWait: limits.QueueWait}
}

func (s *HotPathService) ProxyMissing(now time.Time) bool { return s.state.Gate.Proxies.Missing(now) }

func (s *HotPathService) QueueIncident(incident *store.Incident) {
	s.state.Gate.QueueIncident(incident)
}

func (s *HotPathService) FlushIncidents(ctx context.Context) { s.state.Gate.FlushIncidents(ctx) }

var (
	_ modules.SchildService    = (*HotPathService)(nil)
	_ modules.ConnectsToOthers = (*HotPathService)(nil)
	_ modules.TakesSettings    = (*HotPathService)(nil)
	_ hot_path.HotPath         = (*HotPathService)(nil)
)

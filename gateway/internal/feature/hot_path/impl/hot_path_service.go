package impl

import (
	"context"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// HotPathService is the way of a request in one config:
//
//   - Connect finds the features the gate asks
//   - TakeOver has the gate ask them, in place of those of the config before
//   - the handler and the listeners of the config take Gate and Connections
//
// Everything a request changes lies in HotPathState, which outlives a reload.
type HotPathService struct {
	settings config.HotPathConfig
	state    *HotPathState
	resolver *clientip.Resolver // for the proxies of this config

	// dependencies
	asks request_path.Modules // of Connect

	started bool
}

func NewHotPathService(settings config.HotPathConfig, state *HotPathState, resolver *clientip.Resolver) *HotPathService {
	return &HotPathService{settings: settings, state: state, resolver: resolver}
}

// Connect finds what the gate asks.
func (s *HotPathService) Connect(builtModules modules.BuiltModules) error {
	var err error
	if s.asks.Geo, err = builtModules.FindOrAbsent(geo.NoGeo); err != nil {
		return err
	}
	if s.asks.Allowlist, err = builtModules.FindOrAbsent[allowlist.CalledFromHotPath](allowlist.NoAllowlist); err != nil {
		return err
	}
	if s.asks.AccessLock, err = builtModules.FindOrAbsent(accesslock.NoAccessLocks); err != nil {
		return err
	}
	if s.asks.Crawlers, err = builtModules.FindOrAbsent(crawlers.NoCrawlers); err != nil {
		return err
	}
	if s.asks.BlockedAddresses, err = builtModules.FindOrAbsent(blocked_addresses.NoBlockedAddresses); err != nil {
		return err
	}
	if s.asks.Behaviour, err = builtModules.FindOrAbsent(behaviour.NoBehaviour); err != nil {
		return err
	}
	if s.asks.HumanCheck, err = builtModules.FindOrAbsent(humancheck.NoHumanCheck); err != nil {
		return err
	}
	if s.asks.Group, err = builtModules.FindOrAbsent(cluster.NoCluster); err != nil {
		return err
	}
	if s.asks.WAF, err = builtModules.FindOrAbsent(waf.NoWAF); err != nil {
		return err
	}
	s.asks.Events, err = builtModules.FindOrAbsent(events.NoEvents)
	if err != nil {
		return err
	}
	s.asks.Finished = nil
	for _, module := range builtModules.FindAll[hot_path.ProvidesFinishedStage]() {
		s.asks.Finished = append(s.asks.Finished, module.FinishedStage())
	}
	with, err := builtModules.FindOrAbsent(metrics.NoMetrics)
	if err != nil {
		return err
	}
	rules, err := builtModules.FindOrAbsent(hot_path.NoRulesSwitch)
	if err != nil {
		return err
	}
	s.state.connect(with.Metrics(), rules)
	return nil
}

func (*HotPathService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*HotPathService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (s *HotPathService) TakeOver() {
	s.state.inForce.Do(func() { s.state.Gate.SetReady(true) })
	s.state.Gate.UseModules(s.asks)
}

// ComeIntoForce takes the settings a reload may change.
func (s *HotPathService) ComeIntoForce(context.Context) {
	next := s.state.Gate.Settings()
	next.Resolver = s.resolver
	s.state.Gate.SetSettings(next)
	s.state.Gate.SetWaitingPage(s.settings.WaitingPageOn())
}

func (s *HotPathService) Start() {
	s.started = true
	s.state.start()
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
func (s *HotPathService) Gate() *request_path.Gate { return s.state.Gate }

// Connections bounds the open connections of the listeners.
func (s *HotPathService) Connections() *connlimit.Limiter { return s.state.Connections }

// NetClass is what the limits of connections know of the network of an address.
func (s *HotPathService) NetClass(address netip.Addr) netclass.Class {
	return s.state.netClass(address)
}

func (s *HotPathService) Loaded() bool { return s.state.Gate.Loaded() }

func (s *HotPathService) Ready() bool { return s.state.Gate.Ready() }

func (s *HotPathService) MemoryLimit() int64 { return s.state.memory.Limit }

func (s *HotPathService) BodyLimit() int64 { return s.settings.RequestBodyLimitBytes }

func (s *HotPathService) TempSpaceBytes() int64 { return s.settings.Body.MaxInFlightBytes }

func (s *HotPathService) RequestCounts(now time.Time) hot_path.RequestCounts {
	return s.state.Gate.RequestCounts(now)
}

func (s *HotPathService) ProxyMissing(now time.Time) bool {
	return s.state.Gate.Attribution.Proxies.Missing(now)
}

var (
	_ modules.SchildService    = (*HotPathService)(nil)
	_ modules.ConnectsToOthers = (*HotPathService)(nil)
	_ modules.ComesIntoForce   = (*HotPathService)(nil)
	_ modules.TakesRequests    = (*HotPathService)(nil)
	_ hot_path.HotPath         = (*HotPathService)(nil)
	_ hot_path.UsesTempSpace   = (*HotPathService)(nil)
)

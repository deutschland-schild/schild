package impl

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/for_cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// MonitoringState is the counting of one gateway. All of it outlives a reload,
// because two of it would count wrong or destroy files:
//
//   - The Monitor has the buckets in progress, the minute and the hour behind the
//     live view, and the pages that follow it. A new one would start each of them
//     at zero and mark the buckets as cut. It has metrics.db open and notes in it
//     whether schild ended in order, so a second one would take the first for a
//     crash. The rates of the server are the difference to the reading before.
//   - The ring appends to segments that one writer owns, numbers the requests for
//     the group, and has the key of the day behind the visitor keys, which is
//     never stored: with a new one every visitor of today is another one.
//
// What a config brings is in MonitoringService: this one asks the modules of the config
// that runs (use).
type MonitoringState struct {
	// settings are those the files were opened with. No later config has others
	// (NewMonitoringService).
	settings config.MonitoringConfig

	// instantiated
	monitor         *Monitor                     // nil: off, or metrics.db cannot be opened
	ring            *request_ring.RequestRing    // nil: off, or its directory cannot be used
	metricsExchange *for_cluster.MetricsExchange // nil without monitor

	// state
	core      atomic.Pointer[modules.SchildCore] // of the config that runs
	connected atomic.Pointer[connectedModules]   // its other modules, nil before the first use

	observers   requestObservers
	usesMetrics sync.Once

	// lifecycleLock guards the count of the configs that are started. The files close with
	// the last one: a config that follows starts before the one before it stops.
	lifecycleLock  sync.Mutex
	startedConfigs int
	everStarted    bool // a config was started, so the last stop closes the files
	loops          background_loops.BackgroundLoops
}

// connectedModules are the other modules of one config that the monitoring calls, nil
// for each that is missing.
type connectedModules struct {
	bots        bots.Bots
	hostReports servercheck.HostReports
	observers   []monitoring.RequestObserver
}

// OpenMonitoringState opens the files of the monitoring as the settings want it. It never
// fails: requests are served without the numbers too, and the log says why.
func OpenMonitoringState(c modules.SchildCore, cfg config.MonitoringConfig) *MonitoringState {
	s := &MonitoringState{settings: cfg, loops: background_loops.BackgroundLoops{Log: c.Log}}
	s.core.Store(&c)
	if !cfg.On() {
		c.Log.Info("monitoring.enabled false: no counters, no host sampler, no metrics.db")
		return s
	}
	s.ring = s.openRing(cfg)
	m, err := NewMonitor(MonitorConfig{
		StoragePath: c.DataDir,
		Sites:       c.Sites,
		RequestRing: s.ring,
		Keep:        cfg.Keep,
		Websites:    cfg.Websites,
		Log:         c.Log,
		Sampler: HostSamplerConfig{Linux: runtime.GOOS == "linux", Host: cfg.HostOn(), Mounts: cfg.Mounts,
			Interfaces: cfg.Interfaces, Started: c.Started, Version: "schild " + buildinfo.Version, OS: s.hostOS()},
		Internals: s.internals(),
	}, time.Now())
	if err != nil {
		c.Log.Error("monitoring not started (request handling is not affected)", "err", err)
		if s.ring != nil {
			_ = s.ring.Close()
			s.ring = nil
		}
		return s
	}
	s.monitor = m
	s.metricsExchange = for_cluster.NewMetricsExchange(m, c.Log)
	return s
}

// useMetrics shows the totals of the monitor in m. Every config calls it, and the metrics
// are the same in each.
func (s *MonitoringState) useMetrics(m *metrics.Metrics) {
	if s.monitor == nil {
		return
	}
	s.usesMetrics.Do(func() {
		if err := m.Reg.Register(s.monitor.prometheusCollector()); err != nil {
			s.core.Load().Log.Warn("monitoring: prometheus collector not registered", "err", err)
		}
	})
}

// openRing opens the request ring below storage.path, nil without one.
func (s *MonitoringState) openRing(cfg config.MonitoringConfig) *request_ring.RequestRing {
	c := s.core.Load()
	if !cfg.RequestsOn() {
		c.Log.Info("monitoring.requests off: no single requests kept")
		return nil
	}
	rq, retention := cfg.Requests, c.Config().Retention
	// The ring holds addresses (FEAT-11): raw_ip_days bounds it like the events.
	keep := min(rq.KeepHours, retention.RawIPDays*24)
	r, err := request_ring.NewRequestRing(request_ring.RequestRingConfig{StoragePath: c.DataDir, KeepHours: keep, PinKeepHours: min(retention.EventsDays, retention.RawIPDays) * 24,
		MaxBytes: int64(rq.MaxSizeMB) << 20, Log: c.Log, RobotsDisallowed: s.robotsDisallowed, OnServedHere: s.observers.requestServed,
		// FEAT-11: every record keeps the real (redacted) path.
		RawPath: func(string) bool { return true }})
	if err != nil {
		c.Log.Error("request ring not started (request handling is not affected)", "err", err)
		return nil
	}
	return r
}

func (s *MonitoringState) robotsDisallowed(site string, bot uint16, path string) bool {
	c := s.connected.Load()
	return c != nil && c.bots != nil && c.bots.RobotsDisallowed(site, bot, path)
}

// internals reads schild's own queues and stores.
func (s *MonitoringState) internals() func(full bool) GatewayInternals {
	var storeBytes atomic.Int64
	storeBytes.Store(s.core.Load().Store.SizeBytes())
	return func(full bool) GatewayInternals {
		c := s.core.Load()
		var in GatewayInternals
		used, capacity := c.Events.Queue()
		in.EventQueueUsed, in.EventQueueCapacity = int64(used), int64(capacity)
		in.EventsDroppedTotal = c.Events.Dropped()
		in.EvalSlotsUsed, in.EvalSlotsMax = c.ForMonitoring.EvalSlots()
		if full {
			storeBytes.Store(c.Store.SizeBytes())
		}
		in.StoreBytes = storeBytes.Load()
		in.StoreMaxBytes = int64(c.Config().Retention.MaxSizeMB) << 20
		in.StoreCapUnreachable = c.ForMonitoring.StoreCapUnreachable()
		return in
	}
}

// use puts the modules of a config in place of those of the config before.
func (s *MonitoringState) use(c modules.SchildCore, connected *connectedModules) {
	s.core.Store(&c)
	s.connected.Store(connected)
	s.observers.use(connected.observers)
	if s.monitor != nil {
		s.monitor.UseBots(connected.bots)
	}
	if s.ring != nil {
		s.ring.SetBots(connected.bots)
	}
}

// start is called for each config that starts, stop for each that stops. The
// loops run from the first start to the last stop, which writes what is left
// and closes the files.
func (s *MonitoringState) start() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	s.startedConfigs, s.everStarted = s.startedConfigs+1, true
	if s.startedConfigs > 1 || s.monitor == nil {
		return
	}
	s.monitor.Start(context.Background())
	if s.ring != nil {
		s.ring.Start(context.Background())
	}
	s.loops.Start(context.Background(), "audit-hints", s.watchAudit)
}

func (s *MonitoringState) stop() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs--; s.startedConfigs > 0 {
		return
	}
	s.loops.Stop()
	s.close()
}

// Destruct closes the files when no config was ever started, and does nothing
// otherwise: the last stop closes them.
func (s *MonitoringState) Destruct() error {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if !s.everStarted {
		s.close()
	}
	return nil
}

func (s *MonitoringState) close() {
	log := s.core.Load().Log
	// The ring first: it takes from the monitor.
	if s.ring != nil {
		if err := s.ring.Close(); err != nil {
			log.Warn("component cleanup", "component", "reqring", "err", err)
		}
	}
	if s.monitor != nil {
		if err := s.monitor.Close(); err != nil {
			log.Warn("component cleanup", "component", "monitor", "err", err)
		}
	}
}

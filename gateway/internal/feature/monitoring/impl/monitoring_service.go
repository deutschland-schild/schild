package impl

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// MonitoringService is the monitoring of one config: it tells the counting, which
// outlives the config, which modules run now. None of its settings can
// change at a reload, since the files and the tables have their sizes from them.
type MonitoringService struct {
	// dependencies
	core      modules.SchildCore
	state     *MonitoringState
	connected connectedModules // from Connect
	storage   storage.Storage  // from Connect

	// state
	started bool
}

// NewMonitoringService refuses settings other than those of s: a reload cannot apply them.
func NewMonitoringService(c modules.SchildCore, cfg config.MonitoringConfig, s *MonitoringState) (*MonitoringService, error) {
	if keys := s.settings.ChangedKeys(&cfg); len(keys) > 0 {
		return nil, fmt.Errorf("a reload cannot change apps.schild.modules.%s yet: restart schild to apply it, or take the change back", strings.Join(keys, ", apps.schild.modules."))
	}
	return &MonitoringService{core: c, state: s}, nil
}

func (m *MonitoringService) Connect(others modules.Others) error {
	catalogue, botsErr := modules.FindOrAbsent[bots.Bots](others, nil)
	system, systemErr := modules.FindOrAbsent(others, monitoring.UnknownOperatingSystem)
	inspections, inspectionsErr := modules.FindOrAbsent(others, waf.NoInspections)
	eventLog, eventsErr := modules.FindOrAbsent(others, events.NoEventLog)
	auditLog, auditErr := modules.FindOrAbsent[audit_log.AuditLog](others, nil)
	m.connected = connectedModules{bots: catalogue, inspections: inspections, operatingSystem: system.OperatingSystemSource(), observers: modules.All[monitoring.RequestObserver](others), events: eventLog, auditLog: auditLog}
	with, metricsErr := modules.FindOrAbsent(others, metrics.NoMetrics)
	var storageErr error
	m.storage, storageErr = modules.FindRequired[storage.Storage](others)
	if err := errors.Join(botsErr, systemErr, inspectionsErr, eventsErr, auditErr, metricsErr, storageErr); err != nil {
		return err
	}
	m.state.useMetrics(with.Metrics())
	return nil
}

// Load has the counting read the storage, and bounds the single requests by the retention,
// which people may have changed. At a reload both are there already.
func (m *MonitoringService) Load(context.Context) error {
	m.state.load(m.core, m.storage)
	return nil
}

func (m *MonitoringService) UseSettings(context.Context, modules.Settings) {
	m.state.use(m.core, &m.connected)
}

func (*MonitoringService) StartSlot() modules.StartSlot { return modules.StartSlotMonitoring }

func (*MonitoringService) StopSlot() modules.StopSlot { return modules.StopSlotMonitoring }

func (m *MonitoringService) Start() {
	m.started = true
	m.state.start()
}

func (m *MonitoringService) Stop() {
	if m.started {
		m.started = false
		m.state.stop()
	}
}

// Numbers and Requests look at the pointer: a nil pointer is no nil interface.

func (m *MonitoringService) Numbers() monitoring.Numbers {
	if m.state.monitor == nil {
		return nil
	}
	return m.state.monitor
}

func (m *MonitoringService) Requests() monitoring.Requests {
	if m.state.ring == nil {
		return nil
	}
	return m.state.ring
}

func (m *MonitoringService) Settings() monitoring.Settings {
	cfg := &m.state.settings
	return monitoring.Settings{Enabled: cfg.On(), Host: cfg.HostOn(), Keep: monitoring.Keep(cfg.Keep), RequestsKeepHours: cfg.Requests.KeepHours}
}

func (m *MonitoringService) StorageBounds() monitoring.StorageBounds {
	return StorageBoundsOf(m.state.settings)
}

var (
	_ modules.SchildService        = (*MonitoringService)(nil)
	_ modules.LoadsStoredState     = (*MonitoringService)(nil)
	_ monitoring.Monitoring        = (*MonitoringService)(nil)
	_ cluster.HasGroupExchanges    = (*MonitoringService)(nil)
	_ cluster.HasSharedRequests    = (*MonitoringService)(nil)
	_ cluster.AddsVitals           = (*MonitoringService)(nil)
	_ cluster.ForgetsErasedClients = (*MonitoringService)(nil)
	_ modules.TakesSettings        = (*MonitoringService)(nil)
	_ modules.ConnectsToOthers     = (*MonitoringService)(nil)

	_ hot_path.ProvidesFinishedStage = (*MonitoringService)(nil)
	_ hot_path.FinishedStage         = (*Monitor)(nil)
)

package internal

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/bots"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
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
		return nil, fmt.Errorf("a reload cannot change %s yet: restart schild to apply it, or take the change back", strings.Join(keys, ", "))
	}
	return &MonitoringService{core: c, state: s}, nil
}

func (m *MonitoringService) Connect(builtModules modules.BuiltModules) error {
	catalogue, botsErr := builtModules.FindOrAbsent[bots.Bots](nil)
	system, systemErr := builtModules.FindOrAbsent(monitoring.UnknownOperatingSystem)
	inspections, inspectionsErr := builtModules.FindOrAbsent(waf.NoInspections)
	eventLog, eventsErr := builtModules.FindOrAbsent(events.NoEventLog)
	auditLog, auditErr := builtModules.FindOrAbsent[audit_log.AuditLog](nil)
	m.connected = connectedModules{bots: catalogue, inspections: inspections, operatingSystem: system.OperatingSystemSource(), observers: builtModules.FindAll[monitoring.RequestObserver](), events: eventLog, auditLog: auditLog}
	with, metricsErr := builtModules.FindOrAbsent(metrics.NoMetrics)
	var storageErr error
	m.storage, storageErr = builtModules.FindRequired[storage.Storage]()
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

func (m *MonitoringService) ComeIntoForce(context.Context) {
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
	return monitoring.Settings{Enabled: cfg.On(), Host: cfg.HostOn(), RequestsKeepHours: duration_settings.In(cfg.Requests.Keep, time.Hour), Keep: monitoring.Keep{
		TenSecondsHours: duration_settings.In(cfg.Keep.TenSeconds, time.Hour), MinuteHours: duration_settings.In(cfg.Keep.Minute, time.Hour),
		TenMinutesDays: duration_settings.In(cfg.Keep.TenMinutes, duration_settings.Day)}}
}

func (m *MonitoringService) StorageBounds() monitoring.StorageBounds {
	return StorageBoundsOf(m.state.settings)
}

var (
	_ modules.SchildService          = (*MonitoringService)(nil)
	_ modules.LoadsStoredState       = (*MonitoringService)(nil)
	_ monitoring.Monitoring          = (*MonitoringService)(nil)
	_ cluster.ProvidesGroupExchanges = (*MonitoringService)(nil)
	_ cluster.ProvidesSharedRequests = (*MonitoringService)(nil)
	_ cluster.AddsVitals             = (*MonitoringService)(nil)
	_ cluster.ForgetsErasedClients   = (*MonitoringService)(nil)
	_ modules.ComesIntoForce         = (*MonitoringService)(nil)
	_ modules.ConnectsToOthers       = (*MonitoringService)(nil)

	_ hot_path.ProvidesFinishedStage = (*MonitoringService)(nil)
	_ hot_path.FinishedStage         = (*Monitor)(nil)
)

package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// MonitoringService is the monitoring of one config: it tells the counting, which
// outlives the config, which modules run now. No setting of `monitoring` can
// change at a reload, since the files and the tables have their sizes from them.
type MonitoringService struct {
	// dependencies
	core  modules.SchildCore
	state *MonitoringState

	// state
	started bool
}

func NewMonitoringService(c modules.SchildCore, s *MonitoringState) *MonitoringService {
	return &MonitoringService{core: c, state: s}
}

func (m *MonitoringService) UseSettings(context.Context, modules.Settings) {
	if err := m.state.use(m.core); err != nil {
		ratelog.Error(m.core.Log, "monitoring: bot catalogue", "err", err)
	}
}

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

var (
	_ modules.SchildService = (*MonitoringService)(nil)
	_ monitoring.Monitoring = (*MonitoringService)(nil)
	_ modules.TakesSettings = (*MonitoringService)(nil)
)

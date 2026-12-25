package impl

import (
	"net"
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/config"
)

// MetricsState holds the counters of the gateway. It outlives a reload, or they would
// start again at zero.
type MetricsState struct {
	counters *metrics.Metrics
}

// MetricsService shows the counters in one config, on a listener of its own.
type MetricsService struct {
	settings config.MetricsConfig
	core     modules.SchildCore
	*MetricsState

	takesRequests modules.TakesRequests // from Connect
	listener      net.Listener          // from Load, nil without listeners
	server        *http.Server          // from Start
}

func NewMetricsState() *MetricsState { return &MetricsState{counters: metrics.NewMetrics()} }

func NewMetricsService(settings config.MetricsConfig, core modules.SchildCore, state *MetricsState) *MetricsService {
	return &MetricsService{settings: settings, core: core, MetricsState: state, takesRequests: modules.NobodyTakesRequests}
}

func (s *MetricsService) Connect(builtModules modules.BuiltModules) (err error) {
	s.takesRequests, err = builtModules.FindOrAbsent(modules.NobodyTakesRequests)
	return err
}

// Destruct has nothing to close.
func (*MetricsState) Destruct() error { return nil }

func (s *MetricsState) Metrics() *metrics.Metrics { return s.counters }

func (*MetricsService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*MetricsService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

var (
	_ modules.SchildService    = (*MetricsService)(nil)
	_ modules.ConnectsToOthers = (*MetricsService)(nil)
	_ modules.LoadsStoredState = (*MetricsService)(nil)
	_ modules.EndsCalls        = (*MetricsService)(nil)
	_ metrics.ProvidesMetrics  = (*MetricsService)(nil)
)

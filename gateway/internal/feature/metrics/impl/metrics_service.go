package impl

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
)

// MetricsState holds the counters of the gateway. It outlives a reload, or they would
// start again at zero.
type MetricsState struct {
	counters *metrics.Metrics
}

// MetricsService shows the counters in one config.
type MetricsService struct {
	*MetricsState
}

func NewMetricsState() *MetricsState { return &MetricsState{counters: metrics.NewMetrics()} }

func NewMetricsService(state *MetricsState) *MetricsService {
	return &MetricsService{MetricsState: state}
}

// Destruct has nothing to close.
func (*MetricsState) Destruct() error { return nil }

func (s *MetricsState) Metrics() *metrics.Metrics { return s.counters }

func (*MetricsService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*MetricsService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start has nothing to do: everyone counts without it.
func (*MetricsService) Start() {}

func (*MetricsService) Stop() {}

// MetricsHandler answers GET /metrics.
func (s *MetricsService) MetricsHandler() http.Handler {
	return promhttp.HandlerFor(s.counters.Reg, promhttp.HandlerOpts{})
}

var (
	_ modules.SchildService          = (*MetricsService)(nil)
	_ modules.ProvidesMetricsHandler = (*MetricsService)(nil)
	_ metrics.ProvidesMetrics        = (*MetricsService)(nil)
)

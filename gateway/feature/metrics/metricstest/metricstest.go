// Package metricstest is what the tests of others need of the metrics (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package metricstest

import (
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/feature/metrics/impl"
)

// NewMetricsService counts on in state.
func NewMetricsService(settings config.MetricsConfig, core modules.SchildCore, state *impl.MetricsState) *impl.MetricsService {
	return impl.NewMetricsService(settings, core, state)
}

// NewMetricsState has counted nothing yet.
func NewMetricsState() *impl.MetricsState {
	return impl.NewMetricsState()
}

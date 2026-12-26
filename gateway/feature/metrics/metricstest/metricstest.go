// Package metricstest is what the tests of others need of the metrics (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package metricstest

import (
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/feature/metrics/internal"
)

// NewMetricsService counts on in state.
func NewMetricsService(settings config.MetricsConfig, core modules.SchildCore, state *internal.MetricsState) *internal.MetricsService {
	return internal.NewMetricsService(settings, core, state)
}

// NewMetricsState has counted nothing yet.
func NewMetricsState() *internal.MetricsState {
	return internal.NewMetricsState()
}

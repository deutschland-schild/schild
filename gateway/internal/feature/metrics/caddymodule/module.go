// Package caddymodule registers the metrics with Caddy, as schild.metrics.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/impl"
)

func init() {
	caddy.RegisterModule(new(MetricsServiceFactory))
}

var metricsStates = state_pool.New[*impl.MetricsState]()

// MetricsServiceFactory is the Caddy module schild.metrics. Caddy makes an empty one for
// every config, and Build makes the MetricsService that runs.
type MetricsServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.metrics.
func (*MetricsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.metrics", New: func() caddy.Module { return new(MetricsServiceFactory) }}
}

func (*MetricsServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewMetricsService(metricsStates.Take(c, impl.NewMetricsState)), nil
}

var _ modules.SchildServiceFactory = (*MetricsServiceFactory)(nil)

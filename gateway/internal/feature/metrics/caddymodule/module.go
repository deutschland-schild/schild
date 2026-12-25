// Package caddymodule registers the metrics with Caddy, as schild.metrics.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

func init() {
	caddy.RegisterModule(new(MetricsServiceFactory))
}

var metricsStates = state_pool.New[*impl.MetricsState]()

// MetricsServiceFactory is the Caddy module schild.metrics. Caddy makes one for every config
// and fills in its settings, and Build makes the MetricsService that runs.
type MetricsServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.MetricsConfig
}

// CaddyModule gives the module its name in the config, schild.metrics.
func (*MetricsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.metrics", New: func() caddy.Module { return new(MetricsServiceFactory) }}
}

func (m *MetricsServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *MetricsServiceFactory) Validate() error { return m.Check() }

func (m *MetricsServiceFactory) OwnListener() modules.OwnListener {
	return modules.OwnListener{Setting: "metrics.listen", Address: m.Listen, Opens: true}
}

func (m *MetricsServiceFactory) CheckOwnListener() error { return impl.CheckListener(m.Listen) }

func (*MetricsServiceFactory) PreflightChecks() preflight.Checks { return impl.PreflightChecks() }

func (m *MetricsServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewMetricsService(m.MetricsConfig, c, metricsStates.Take(c, impl.NewMetricsState)), nil
}

var (
	_ modules.SchildServiceFactory      = (*MetricsServiceFactory)(nil)
	_ modules.ProvidesOwnListener       = (*MetricsServiceFactory)(nil)
	_ modules.ChecksOwnListener         = (*MetricsServiceFactory)(nil)
	_ preflight.ProvidesPreflightChecks = (*MetricsServiceFactory)(nil)
	_ caddy.Provisioner                 = (*MetricsServiceFactory)(nil)
	_ caddy.Validator                   = (*MetricsServiceFactory)(nil)
)

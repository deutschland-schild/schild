// Package caddymodule registers the monitoring with Caddy, as schild.monitoring. A build
// without it counts nothing.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
)

func init() {
	caddy.RegisterModule(new(MonitoringServiceFactory))
}

var monitoringStates = state_pool.New[*impl.MonitoringState]()

// MonitoringServiceFactory is the Caddy module schild.monitoring. Caddy makes one for
// every config and fills in its settings, and Build makes the MonitoringService that runs.
type MonitoringServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.MonitoringConfig
}

// CaddyModule gives the module its name in the config, schild.monitoring.
func (*MonitoringServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.monitoring", New: func() caddy.Module { return new(MonitoringServiceFactory) }}
}

func (m *MonitoringServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *MonitoringServiceFactory) Validate() error { return m.Check() }

// StorageBounds is for the disk budget, which counts before anything is built.
func (m *MonitoringServiceFactory) StorageBounds() monitoring.StorageBounds {
	return impl.StorageBoundsOf(m.MonitoringConfig)
}

// Build opens the files for the first config only. The next ones go on with them, and have
// to have the same settings.
func (m *MonitoringServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := monitoringStates.Take(c, func() *impl.MonitoringState { return impl.OpenMonitoringState(c, m.MonitoringConfig) })
	s, err := impl.NewMonitoringService(c, m.MonitoringConfig, state)
	if err != nil {
		return nil, err // not s: a nil pointer is no nil interface
	}
	return s, nil
}

var (
	_ modules.SchildServiceFactory = (*MonitoringServiceFactory)(nil)
	_ monitoring.PlansStorage      = (*MonitoringServiceFactory)(nil)
	_ caddy.Provisioner            = (*MonitoringServiceFactory)(nil)
	_ caddy.Validator              = (*MonitoringServiceFactory)(nil)
)

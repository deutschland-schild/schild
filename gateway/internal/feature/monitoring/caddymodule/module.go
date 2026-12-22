// Package caddymodule registers the monitoring with Caddy, as schild.monitoring. A build
// without it starts only when schild.yaml says monitoring.enabled: false.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
)

func init() {
	caddy.RegisterModule(new(MonitoringServiceFactory))
}

var monitoringStates = state_pool.New[*impl.MonitoringState]()

// MonitoringServiceFactory is the Caddy module schild.monitoring. Caddy makes an empty one
// for every config, and Build makes the MonitoringService that runs.
type MonitoringServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.monitoring.
func (*MonitoringServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.monitoring", New: func() caddy.Module { return new(MonitoringServiceFactory) }}
}

// Build opens the files for the first config only. The next ones go on with them.
func (*MonitoringServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewMonitoringService(c, monitoringStates.Take(c, func() *impl.MonitoringState { return impl.OpenMonitoringState(c) })), nil
}

var _ modules.SchildServiceFactory = (*MonitoringServiceFactory)(nil)

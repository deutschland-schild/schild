// Package caddymodule registers the module schild.monitoring with Caddy. A build
// that does not import it counts nothing and keeps no single requests. It starts
// only when schild.yaml says monitoring.enabled: false.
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

// states holds the counting of each running gateway, by its database. It
// outlives a reload (impl.MonitoringState says why).
var states = state_pool.New[*impl.MonitoringState]()

// MonitoringServiceFactory is the Caddy module schild.monitoring.
type MonitoringServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.monitoring.
func (*MonitoringServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.monitoring", New: func() caddy.Module { return new(MonitoringServiceFactory) }}
}

// Build makes the monitoring of one config. The first one opens the files, the
// next go on with them.
func (*MonitoringServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewMonitoringService(c, states.Take(c, func() *impl.MonitoringState { return impl.Open(c) })), nil
}

var _ modules.SchildServiceFactory = (*MonitoringServiceFactory)(nil)

// Package caddymodule registers the module schild.monitoring with Caddy. A build
// that does not import it counts nothing and keeps no single requests. It starts
// only when schild.yaml says monitoring.enabled: false.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
)

func init() {
	caddy.RegisterModule(new(MonitoringServiceFactory))
}

// states holds the counting of each running gateway, by its database. It
// outlives a reload (impl.MonitoringState says why).
var states = caddy.NewUsagePool()

type pooled struct{ *impl.MonitoringState }

// Destruct runs when the last config gives the state back. When Caddy ends, that
// can be before the gateway stops: Caddy cleans up the modules of a config in any
// order. The gateway still counts and fetches requests of its group then, so the
// files are closed here only when no config was started.
func (p pooled) Destruct() error {
	p.CloseUnstarted()
	return nil
}

// MonitoringServiceFactory is the Caddy module schild.monitoring.
type MonitoringServiceFactory struct {
	store *store.Store // the key in states, nil before Build
}

// CaddyModule gives the module its name in the config, schild.monitoring.
func (*MonitoringServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.monitoring", New: func() caddy.Module { return new(MonitoringServiceFactory) }}
}

// Build makes the monitoring of one config. The first one opens the files, the
// next go on with them.
func (m *MonitoringServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	s, _, err := states.LoadOrNew(c.Store, func() (caddy.Destructor, error) { return pooled{impl.Open(c)}, nil })
	if err != nil {
		return nil, err
	}
	m.store = c.Store
	return impl.NewMonitoringService(c, s.(pooled).MonitoringState), nil
}

// Cleanup runs when the config ends or was refused.
func (m *MonitoringServiceFactory) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := states.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*MonitoringServiceFactory)(nil)
	_ caddy.CleanerUpper           = (*MonitoringServiceFactory)(nil)
)

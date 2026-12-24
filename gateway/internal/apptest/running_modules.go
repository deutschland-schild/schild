//go:build !release

package apptest

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
)

// Module returns the module of the gateway that runs now and has the type M.
func (h *Harness) Module[M any]() M {
	h.T.Helper()
	found, ok := moduleOf[M](h.Gateway)
	if !ok {
		h.T.Fatalf("the gateway runs no %s", reflect.TypeFor[M]())
	}
	return found
}

// ModuleOf is Module for a gateway without a harness. A build without the module is a mistake
// of the test.
func ModuleOf[M any](gw *core.Gateway) M {
	found, ok := moduleOf[M](gw)
	if !ok {
		panic(fmt.Sprintf("the gateway runs no %s", reflect.TypeFor[M]()))
	}
	return found
}

func moduleOf[M any](gw *core.Gateway) (found M, ok bool) {
	for _, m := range gw.RunningModules() {
		if m, ok := m.(M); ok {
			return m, true
		}
	}
	return found, false
}

// ReleasedClientsOf are the clients the operator released in gw.
func ReleasedClientsOf(gw *core.Gateway) released_clients.EditsReleasedClients {
	return ModuleOf[released_clients.EditsReleasedClients](gw)
}

// DatabaseOf is schild.db of gw. It is the same through every reload.
func DatabaseOf(gw *core.Gateway) *store.Store { return ModuleOf[storage.Storage](gw).Database() }

// MetricsOf are the counters of gw, those nobody reads in a build without the module.
func MetricsOf(gw *core.Gateway) *metrics.Metrics {
	if m, ok := moduleOf[metrics.ProvidesMetrics](gw); ok {
		return m.Metrics()
	}
	return metrics.NoMetrics.Metrics()
}

func monitoringOf(gw *core.Gateway) monitoring.Monitoring {
	if m, ok := moduleOf[monitoring.Monitoring](gw); ok {
		return m
	}
	return monitoring.NoMonitoring
}

// NumbersOf are what the monitoring of gw counted, nil when it is off or not in the build.
func NumbersOf(gw *core.Gateway) monitoring.Numbers { return monitoringOf(gw).Numbers() }

// RequestsOf are the last requests of gw, nil when it keeps none.
func RequestsOf(gw *core.Gateway) monitoring.Requests { return monitoringOf(gw).Requests() }

// SetInstalledAt moves the first start of gw, which the learning period of the behaviour rules
// counts from, and has its modules take the settings again.
func SetInstalledAt(ctx context.Context, gw *core.Gateway, at time.Time) error {
	if err := DatabaseOf(gw).SetInstalledAt(ctx, at); err != nil {
		return err
	}
	for _, m := range gw.RunningModules() {
		if m, ok := m.(modules.UsesSettings); ok {
			m.UseSettings(ctx, modules.Settings{Site: gw.Config()})
		}
	}
	return nil
}

// HotPathOf is the hot path of the config that runs in gw.
func HotPathOf(gw *core.Gateway) *hot_path.HotPathService {
	return ModuleOf[*hot_path.HotPathService](gw)
}

// InspectorOf runs the requests of gw through the rules.
func InspectorOf(gw *core.Gateway) *request_inspection.Inspector {
	return GateOf(gw).Modules().WAF.(interface {
		Inspector() *request_inspection.Inspector
	}).Inspector()
}

// GateOf is the gate that checks the requests of gw.
func GateOf(gw *core.Gateway) *request_path.Gate { return HotPathOf(gw).Gate() }

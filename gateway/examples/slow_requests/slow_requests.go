// Package slow_requests is an example of a Schild module that somebody else wrote. It counts the
// requests that take too long, for each website:
//
//	slow_requests_total{website="shop"} 3
//
// It uses the public packages of the gateway only. Their API is unstable: it can change in any
// release.
package slow_requests

import (
	"context"
	"errors"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
)

// Whoever imports the package has the module in the Caddy they build.
func init() {
	caddy.RegisterModule(new(SlowRequestsServiceFactory))
}

// SlowRequestsServiceFactory is the Caddy module schild.slow_requests with its settings. Schild
// finds it by its name and reads the settings from the Caddyfile, by their json tags:
//
//	schild {
//		slow_requests {
//			over 500ms
//		}
//	}
type SlowRequestsServiceFactory struct {
	// Over is how long a request may take. The default is one second.
	Over caddy.Duration `json:"over,omitempty"`
}

func (*SlowRequestsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.slow_requests", New: func() caddy.Module { return new(SlowRequestsServiceFactory) }}
}

// Provision sets the defaults, Validate refuses a wrong setting. Caddy calls both, also for
// `caddy validate`.
func (f *SlowRequestsServiceFactory) Provision(caddy.Context) error {
	if f.Over == 0 {
		f.Over = caddy.Duration(time.Second)
	}
	return nil
}

func (f *SlowRequestsServiceFactory) Validate() error {
	if f.Over < 0 {
		return errors.New("slow_requests: over is less than nothing")
	}
	return nil
}

// Build makes the service for one config. A reload builds a new one.
func (f *SlowRequestsServiceFactory) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return &SlowRequestsService{over: time.Duration(f.Over)}, nil
}

// SlowRequestsService counts the slow requests while its config runs.
type SlowRequestsService struct {
	over time.Duration
	slow *prometheus.CounterVec // by website
}

// Connect finds the other modules. In a build without schild.metrics NoMetrics takes its place:
// the counter works, and nobody reads it.
func (s *SlowRequestsService) Connect(builtModules modules.BuiltModules) error {
	with, err := builtModules.FindOrAbsent(metrics.NoMetrics)
	if err != nil {
		return err
	}
	s.slow = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "slow_requests_total",
		Help: "Requests that took longer than slow_requests.over.",
	}, []string{"website"})
	err = with.Metrics().Reg.Register(s.slow)
	// The metrics outlive a reload, so the config before has registered the counter already.
	if before, ok := errors.AsType[prometheus.AlreadyRegisteredError](err); ok {
		s.slow, err = before.ExistingCollector.(*prometheus.CounterVec), nil
	}
	return err
}

// FinishedStage has the hot path call Finished at the end of every request.
func (s *SlowRequestsService) FinishedStage() hot_path.FinishedStage { return s }

// Finished runs inside the request, so it must not wait for anything.
func (s *SlowRequestsService) Finished(request hot_path.FinishedRequest) {
	if request.Timed && request.Duration > s.over {
		s.slow.WithLabelValues(request.Facts.Website).Inc()
	}
}

func (*SlowRequestsService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*SlowRequestsService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start and Stop are for work in the background. This module has none.
func (*SlowRequestsService) Start() {}

func (*SlowRequestsService) Stop() {}

// Schild asks for these interfaces. The compiler says here when one does not fit any more.
var (
	_ caddy.Provisioner              = (*SlowRequestsServiceFactory)(nil)
	_ caddy.Validator                = (*SlowRequestsServiceFactory)(nil)
	_ modules.SchildServiceFactory   = (*SlowRequestsServiceFactory)(nil)
	_ modules.SchildService          = (*SlowRequestsService)(nil)
	_ modules.ConnectsToOthers       = (*SlowRequestsService)(nil)
	_ hot_path.ProvidesFinishedStage = (*SlowRequestsService)(nil)
	_ hot_path.FinishedStage         = (*SlowRequestsService)(nil)
)

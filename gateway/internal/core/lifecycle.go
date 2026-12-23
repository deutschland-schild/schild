package core

import (
	"context"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
)

// Component is a subsystem managed explicitly by Gateway.
// Unlike Caddy's init()-based module registry, components are constructed and
// registered explicitly in core.NewGateway so dependencies stay statically traceable.
type Component interface {
	Name() string
}

// LoopRunner is implemented by components that run a long-lived background loop.
// Gateway starts each LoopRunner through goLoop (panic recovery, restart, and
// clean shutdown via context cancellation).
type LoopRunner interface {
	Component
	Run(ctx context.Context)
}

// Reloadable is implemented by components that react to runtime configuration
// changes. Implementations follow build-new -> validate -> swap -> cleanup.
type Reloadable interface {
	Component
	Apply(ctx context.Context, cfg *config.Site) error
}

// Cleaner is optionally implemented by components that release resources when
// the owning Gateway shuts down. Cleanups run in reverse registration order.
type Cleaner interface {
	Component
	Cleanup() error
}

// Route is a single HTTP endpoint exposed by a component for mounting on a
// management listener (inspired by Caddy's AdminRoute). Returning routes keeps
// features decoupled from management server packages.
type Route struct {
	Pattern string
	Handler http.Handler
}

// loopComponent adapts a plain background loop function to LoopRunner.
type loopComponent struct {
	name string
	run  func(context.Context)
}

func (l loopComponent) Name() string            { return l.name }
func (l loopComponent) Run(ctx context.Context) { l.run(ctx) }

func newLoopComponent(name string, run func(context.Context)) LoopRunner {
	return loopComponent{name: name, run: run}
}

type cleanerComponent struct {
	name  string
	close func() error
}

func (c cleanerComponent) Name() string   { return c.name }
func (c cleanerComponent) Cleanup() error { return c.close() }

func newCleanerComponent(name string, closeFn func() error) Cleaner {
	return cleanerComponent{name: name, close: closeFn}
}

// registerComponent adds c to Gateway's explicit lifecycle list.
func (gw *Gateway) registerComponent(c Component) {
	if c == nil {
		return
	}
	gw.components = append(gw.components, c)
}

// startComponents launches every registered LoopRunner via goLoop in
// registration order.
func (gw *Gateway) startComponents(ctx context.Context) {
	for _, c := range gw.components {
		if r, ok := c.(LoopRunner); ok {
			gw.goLoop(ctx, r.Name(), r.Run)
		}
	}
}

// applyComponents propagates a validated runtime config to every registered
// Reloadable component in registration order.
func (gw *Gateway) applyComponents(ctx context.Context, cfg *config.Site) error {
	for _, c := range gw.components {
		if r, ok := c.(Reloadable); ok {
			if err := r.Apply(ctx, cfg); err != nil {
				return err
			}
		}
	}
	return nil
}

// cleanupComponents invokes Cleanup on every registered Cleaner in reverse
// registration order, logging any error without stopping subsequent cleanups.
func (gw *Gateway) cleanupComponents() {
	for i := len(gw.components) - 1; i >= 0; i-- {
		if cl, ok := gw.components[i].(Cleaner); ok {
			if err := cl.Cleanup(); err != nil && gw.log != nil {
				gw.log.Warn("component cleanup", "component", cl.Name(), "err", err)
			}
		}
	}
}

// registerDefaultComponents wires Gateway's background loops and shutdown cleanups
// into the explicit component lifecycle in a single readable place.
func (gw *Gateway) registerDefaultComponents() {
	gw.registerComponent(newLoopComponent("events", gw.Events.Run))
	gw.registerComponent(newLoopComponent("incidents", func(ctx context.Context) {
		gw.Gate.RunIncidents(ctx, gw.Store)
	}))
	gw.registerComponent(newLoopComponent("body-spool", gw.spoolLoop))
	gw.registerComponent(newLoopComponent("memory", gw.watchMemory))
	// Reports the suppressed tail of rate-limited warnings (ADR-0011 section 5).
	gw.registerComponent(newLoopComponent("ratelog", ratelog.Default.Run))
	gw.registerComponent(newLoopComponent("summaries", func(ctx context.Context) {
		every(ctx, time.Minute, func() {
			gw.flushSummaries(ctx)
			if xs, err := gw.Store.ActiveExceptions(ctx, time.Now()); err == nil {
				gw.Gate.Exceptions.Load(xs)
			}
		})
	}))
	gw.registerComponent(newLoopComponent("retention", gw.Retention.Run))
	gw.registerComponent(newLoopComponent("audit", gw.Audit.Run))
	if gw.mirror != nil {
		gw.registerComponent(newCleanerComponent("event-mirror", func() error {
			gw.mirror.Close()
			return nil
		}))
	}
	gw.registerComponent(newLoopComponent("storage-budget", gw.storageBudgetLoop))
}

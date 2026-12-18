package app

import (
	"context"
	"net/http"

	"github.com/deutschland-schild/schild/contract/config"
)

// Component is a subsystem managed explicitly by App.
// Unlike Caddy's init()-based module registry, components are constructed and
// registered explicitly in App.New so dependencies stay statically traceable.
type Component interface {
	Name() string
}

// LoopRunner is implemented by components that run a long-lived background loop.
// App starts each LoopRunner through goLoop (panic recovery, restart, and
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
// the owning App shuts down. Cleanups run in reverse registration order.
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

func (l loopComponent) Name() string              { return l.name }
func (l loopComponent) Run(ctx context.Context)   { l.run(ctx) }

func newLoopComponent(name string, run func(context.Context)) LoopRunner {
	return loopComponent{name: name, run: run}
}

// registerComponent adds c to App's explicit lifecycle list.
func (a *App) registerComponent(c Component) {
	if c == nil {
		return
	}
	a.components = append(a.components, c)
}

// startComponents launches every registered LoopRunner via goLoop.
func (a *App) startComponents(ctx context.Context) {
	for _, c := range a.components {
		if r, ok := c.(LoopRunner); ok {
			a.goLoop(ctx, r.Name(), r.Run)
		}
	}
}

// applyComponents propagates a validated runtime config to every registered
// Reloadable component in registration order.
func (a *App) applyComponents(ctx context.Context, cfg *config.Site) error {
	for _, c := range a.components {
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
func (a *App) cleanupComponents() {
	for i := len(a.components) - 1; i >= 0; i-- {
		if cl, ok := a.components[i].(Cleaner); ok {
			if err := cl.Cleanup(); err != nil && a.log != nil {
				a.log.Warn("component cleanup", "component", cl.Name(), "err", err)
			}
		}
	}
}

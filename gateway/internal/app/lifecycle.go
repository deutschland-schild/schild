package app

import (
	"context"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/geo"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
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

// Starter is implemented by components whose Start method spawns its own
// background work and returns immediately.
type Starter interface {
	Component
	Start(ctx context.Context)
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

type starterComponent struct {
	name  string
	start func(context.Context)
	close func() error
}

func (s starterComponent) Name() string              { return s.name }
func (s starterComponent) Start(ctx context.Context) { s.start(ctx) }
func (s starterComponent) Cleanup() error {
	if s.close == nil {
		return nil
	}
	return s.close()
}

func newStarterComponent(name string, start func(context.Context), closeFn func() error) Component {
	return starterComponent{name: name, start: start, close: closeFn}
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

// registerComponent adds c to App's explicit lifecycle list.
func (a *App) registerComponent(c Component) {
	if c == nil {
		return
	}
	a.components = append(a.components, c)
}

// startComponents launches every registered LoopRunner via goLoop and every
// Starter via Start(ctx) in registration order.
func (a *App) startComponents(ctx context.Context) {
	for _, c := range a.components {
		if r, ok := c.(LoopRunner); ok {
			a.goLoop(ctx, r.Name(), r.Run)
		}
		if s, ok := c.(Starter); ok {
			s.Start(ctx)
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

// registerDefaultComponents wires App's background loops and shutdown cleanups
// into the explicit component lifecycle in a single readable place.
func (a *App) registerDefaultComponents() {
	a.registerComponent(newLoopComponent("events", a.Events.Run))
	a.registerComponent(newLoopComponent("incidents", func(ctx context.Context) {
		a.Gate.RunIncidents(ctx, a.Store)
	}))
	a.registerComponent(newLoopComponent("body-spool", a.spoolLoop))
	a.registerComponent(newLoopComponent("memory", a.watchMemory))
	// Reports the suppressed tail of rate-limited warnings (ADR-0011 section 5).
	a.registerComponent(newLoopComponent("ratelog", ratelog.Default.Run))
	a.registerComponent(newLoopComponent("crowdsec", a.Repos.Run))
	a.registerComponent(newLoopComponent("allowlist-reload", func(ctx context.Context) {
		every(ctx, 2*time.Second, func() {
			if v := a.Store.AllowVersion(ctx); v != a.allowVersion.Load() {
				_ = a.ReloadAllow(ctx)
			}
		})
	}))
	a.registerComponent(newLoopComponent("allowlist-dns", func(ctx context.Context) {
		every(ctx, 5*time.Minute, func() { a.Allow.RefreshDNS(ctx) })
	}))
	a.registerComponent(newLoopComponent("behaviour-sweep", tick(time.Minute, a.Behaviour.Sweep)))
	a.registerComponent(newLoopComponent("summaries", func(ctx context.Context) {
		every(ctx, time.Minute, func() {
			a.flushSummaries(ctx)
			if xs, err := a.Store.ActiveExceptions(ctx, time.Now()); err == nil {
				a.Gate.Exceptions.Load(xs)
			}
		})
	}))
	a.registerComponent(newLoopComponent("retention", a.retentionLoop))
	a.registerComponent(newLoopComponent("audit", a.Audit.Run))
	if a.Hosts != nil {
		a.registerComponent(newLoopComponent("hosts", a.Hosts.Loop))
	}
	if a.mirror != nil {
		a.registerComponent(newCleanerComponent("event-mirror", func() error {
			a.mirror.Close()
			return nil
		}))
	}
	if a.Monitor != nil {
		a.registerComponent(newStarterComponent("monitor", a.Monitor.Start, a.Monitor.Close))
	}
	if a.Requests != nil {
		a.registerComponent(newStarterComponent("reqring", a.Requests.Start, a.Requests.Close))
	}
	if a.Exporter != nil {
		a.registerComponent(newStarterComponent("exporter", a.Exporter.Start, func() error {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			a.Exporter.Close(sctx)
			return nil
		}))
	}
	if a.botEngine != nil {
		a.registerComponent(newStarterComponent("bots", a.botEngine.Start, func() error {
			a.botEngine.Close()
			return nil
		}))
	}
	if a.robots != nil {
		a.registerComponent(newStarterComponent("robots-store", a.robots.Start, func() error {
			a.robots.Close()
			return nil
		}))
		a.registerComponent(newLoopComponent("robots", a.robotsLoop))
	}
	a.registerComponent(newLoopComponent("storage-budget", a.storageBudgetLoop))
	// The geo download is the only outbound connection of geo; it never
	// blocks request handling.
	if a.GeoUpdater != nil {
		a.registerComponent(newLoopComponent("geo-download", a.GeoUpdater.Run))
	}
	a.registerComponent(newLoopComponent("geo-reload", tick(time.Hour, func() {
		if a.Geo != nil {
			if err := a.Geo.Reload(); err != nil {
				// No database at all was said once at start.
				if _, ok := geo.Found(a.Config().Geo.DBPath); ok {
					a.log.Warn("geo reload", "err", err)
				}
			}
		}
	})))
}

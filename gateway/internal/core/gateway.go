package core

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
	"github.com/deutschland-schild/schild/gateway/internal/lib/body_temp"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// Options of a run.
type Options struct {
	// Settings are those of the gateway itself, with their defaults and checked.
	Settings gateway_settings.GatewaySettings
	// DataDir wins over the one of the settings and of the environment (tests).
	DataDir string
	Log     *slog.Logger
	// Test hooks.
	NoListeners bool // do not start Caddy, dashboard and metrics listeners
	// BodyTemp is set by the process that owns the data directory: it
	// empties the temp space of bodies and points this process at it. Tests
	// leave it off, TMPDIR belongs to the whole test binary.
	BodyTemp bool
	// ProxiesInFront are SchildCore.Proxies of a gateway without a Caddyfile (tests).
	ProxiesInFront modules.ProxiesInFront
	// BeforeLoops runs before Start starts the loops (tests).
	BeforeLoops func(gw *Gateway)
	// Caddyfile is the Caddyfile of the config Caddy starts (caddyfile.go). nil: the operator
	// wrote the sites for a Caddy of his own, and schild does not know them.
	//
	// TODO(RFC-0153): the gateway needs the websites, not the Caddyfile. The
	// adapter shall hand them over (section 3, "TODO").
	Caddyfile *caddy_config.Caddyfile
	// OwnWebsites are the websites of these sites (caddy_config.WebsitesOfOwnSites). Only
	// without a Caddyfile, nil: one website.
	OwnWebsites *modules.WebsitesOfConfig
	// Modules are those of the first config.
	Modules LoadedModules
	// Load gives Caddy a config, nil in tests without Caddy.
	Load func(cfgJSON []byte) error
}

// TestOptions changes the options of a gateway that Caddy starts. nil outside
// of tests; package apptest sets it.
var TestOptions func(*Options)

// Gateway is one running schild.
type Gateway struct {
	// run is the state of Start and Stop (run.go).
	run runState
	// ingress is the Caddyfile that runs (ReloadIngress).
	ingress caddy_config.RunningConfig
	first   *caddy_config.CheckedCaddyfile // the Caddyfile of Options.Caddyfile
	opts    Options
	log     *slog.Logger
	mu      sync.Mutex
	dataDir string

	// Identity is SchildCore.Gateway.
	Identity *modules.GatewayIdentity

	started time.Time
	// modules are those of the config that runs (modules.go).
	modules atomic.Pointer[moduleSet]
	// websites are those of the config that runs (Websites, UseWebsites).
	websites atomic.Pointer[modules.WebsitesOfConfig]
	// leaving: the process is about to end (DrainTraffic).
	leaving atomic.Bool
	// loops are the background loops of the gateway itself. Stop waits for them before it
	// closes the stores. The modules have their own, and end them in their Stop.
	loops background_loops.BackgroundLoops
	// loopsCtx is the context of Loops, which ends them.
	loopsCtx context.Context
	// drainCh is closed by Drain.
	drainCh   chan struct{}
	drainOnce sync.Once
}

// Settings are those of the gateway itself.
func (gw *Gateway) Settings() gateway_settings.GatewaySettings { return gw.opts.Settings }

// NewGateway builds the gateway without starting listeners or loops. The phase helpers
// in init.go run in order: configuration, shared services, then the
// modules with what is stored.
func NewGateway(ctx context.Context, opts Options) (_ *Gateway, err error) {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	gw := &Gateway{opts: opts, log: log, loops: background_loops.BackgroundLoops{Log: log}, started: time.Now().UTC(), drainCh: make(chan struct{}), Identity: new(modules.GatewayIdentity), run: runState{done: make(chan struct{})}}
	gw.dataDir = opts.Settings.DataDirectory(opts.DataDir)
	ctx, gw.run.cancelNew = context.WithCancel(ctx)
	defer func() {
		if err != nil {
			gw.run.cancelNew()
		}
	}()
	if opts.BodyTemp {
		// prepareBodyTemp points TMPDIR at the temp space of bodies: claim it
		// while it still holds the previous value.
		gw.run.tmpClaim = body_temp.ClaimTmpdir(gw.dataDir)
		defer func() {
			if err != nil {
				gw.run.tmpClaim.Release()
			}
		}()
	}
	if err := gw.prepareBodyTemp(); err != nil {
		return nil, err
	}
	if opts.Caddyfile != nil {
		if err := caddy_config.DropSentCaddyfile(opts.Caddyfile.File, gw.dataDir, gw.log); err != nil {
			return nil, err
		}
		if gw.first, err = gw.configFor(opts.Caddyfile.File, opts.Modules.Factories).CheckCaddyfileOf(opts.Caddyfile); err != nil {
			return nil, err
		}
	}
	gw.prepareServices()
	if err := gw.wireManagement(ctx); err != nil {
		return nil, err
	}
	return gw, nil
}

// Loops starts the background goroutines (no listeners): those of the gateway itself, and
// the modules in the order of their StartSlot.
func (gw *Gateway) Loops(ctx context.Context) {
	gw.loopsCtx = ctx
	set := gw.modules.Load()
	for slot := range modules.StartSlots() {
		if slot == modules.StartSlotEvents {
			// Reports the suppressed tail of rate-limited warnings (ADR-0011 section 5).
			gw.loops.Start(ctx, "ratelog", ratelog.Default.Run)
		}
		set.startSlot(slot)
	}
}

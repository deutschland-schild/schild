package caddyplugin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// states holds the running gateway of each data directory. The key is the
// directory alone: a reload with a changed config finds the gateway that
// runs, with its counters, its store and its listeners.
var states = caddy.NewUsagePool()

// state is a running gateway and its log. During a reload two configs use
// it, the old one and the new one.
type state struct {
	log logTarget
	app *core.Gateway
}

// Destruct stops the gateway: no config uses it any more.
func (s *state) Destruct() error {
	s.app.Stop()
	return nil
}

// running is the gateway that runs on dataDir, nil for none.
func running(dataDir string) (found *core.Gateway) {
	states.Range(func(key, value any) bool {
		if key == dataDir {
			found = value.(*state).app
		}
		return found == nil
	})
	return found
}

// runsElsewhere reports whether this process has a gateway on another directory than dataDir.
func runsElsewhere(dataDir string) (found bool) {
	states.Range(func(key, _ any) bool {
		found = key != dataDir
		return !found
	})
	return found
}

// check checks the config, also against the gateway that runs on its data directory. It starts
// and changes nothing.
func (a *App) check() (err error) {
	a.SetDefaults()
	if err := a.Check(); err != nil {
		return err
	}
	if err := core.CheckOwnListeners(a.modules.Factories); err != nil {
		return err
	}
	if err := caddy_config.CheckModuleListeners(a.GatewaySettings, a.modules.Factories); err != nil {
		return err
	}
	a.dataDir = a.DataDirectory("")
	if runsElsewhere(a.dataDir) {
		// Another directory is another gateway: it would start without the database and the
		// counters of the one that runs, which would stop.
		return &core.StartOnlyError{Keys: []string{"data_dir"}}
	}
	if a.Caddyfile != nil {
		if err := (caddy_config.ConfigFor{Caddyfile: a.Caddyfile.File, DataDir: a.dataDir, Loaded: a.modules.Factories}).CheckSites(a.Caddyfile); err != nil {
			return err
		}
	}
	if g := running(a.dataDir); g == nil && a.Caddyfile != nil && a.Caddyfile.Replaces != "" {
		err = errors.New("the gateway this Caddyfile was meant for does not run any more")
	} else if g == nil {
		err = store.Check(filepath.Join(a.dataDir, "schild.db"))
	} else if err = inspects(g); err == nil {
		a.change, err = g.CheckLoad(context.Background(), a.GatewaySettings, a.Caddyfile, a.modules)
	}
	if err != nil {
		return err
	}
	if a.change != nil {
		return a.hold()
	}
	return nil
}

// Start is called by Caddy when it runs the config. With a gateway that runs there is nothing to do
// yet: another app of the config may still fail to start, and Caddy then
// keeps the old config (loaded).
func (a *App) Start() error {
	if err := a.checkWebsites(); err != nil {
		if a.st == nil {
			close(a.gateway.Started) // as hold does after an error
		}
		return fmt.Errorf("schild: %w", err)
	}
	if a.st != nil {
		return nil // a reload
	}
	return a.hold()
}

// checkWebsites refuses a config with a website on the listener of a module, and reads the
// websites of an operator who wrote the sites himself. Provision is too early: the websites are provisioned after it, and need this app for that.
func (a *App) checkWebsites() error {
	app, err := a.ctx.AppIfConfigured("http")
	if errors.Is(err, caddy.ErrNotConfigured) {
		return nil
	}
	if err != nil {
		return err
	}
	if a.gateway.OwnSites {
		if a.ownWebsites, err = caddy_config.WebsitesOfOwnSites(app.(*caddyhttp.App), a.gateway.NamedWebsites()); err != nil {
			return err
		}
	}
	return caddy_config.CheckWebsitesOfCaddy(app.(*caddyhttp.App), a.modules.Factories)
}

// hold takes the gateway of the data directory from the pool, which starts it
// when none runs, and hands it to the other modules of the config.
func (a *App) hold() error {
	defer close(a.gateway.Started) // after an error too: nobody waits longer
	v, _, err := states.LoadOrNew(a.dataDir, func() (caddy.Destructor, error) {
		return newState(a.GatewaySettings, a.Caddyfile, a.ownWebsites, a.modules, a.log)
	})
	if err != nil {
		return fmt.Errorf("schild: %w", err)
	}
	a.st = v.(*state)
	// At a reload the new modules take over later (loaded), but the handlers of this
	// config are bound now.
	ofConfig := a.st.app.RunningModules()
	if a.change != nil {
		ofConfig = a.change.Modules()
	}
	hotPath, err := ofConfig.FindRequired[hot_path.HotPath]()
	if err != nil {
		return err
	}
	a.gateway.HotPath, a.gateway.Modules = hotPath, ofConfig
	return nil
}

// loaded takes over the settings and the log of the config. Caddy calls it
// when every app of the config has started, before it ends the old config.
type loaded struct{ a *App }

// Handle runs once every app of the config has started (event "started").
func (l loaded) Handle(ctx context.Context, _ caddy.Event) error {
	a := l.a
	a.st.log.set(a.log)
	if a.change == nil {
		a.st.app.FirstConfigRuns(ctx)
		return nil
	}
	return a.change.Apply(ctx, a.ownWebsites)
}

func newState(settings gateway_settings.GatewaySettings, file *caddy_config.Caddyfile, ownWebsites *modules.WebsitesOfConfig, loaded core.LoadedModules, log *slog.Logger) (*state, error) {
	s := new(state)
	s.log.set(log)
	opts := core.Options{
		Settings:    settings,
		Caddyfile:   file,
		OwnWebsites: ownWebsites,
		Load:        func(cfg []byte) error { return caddy.Load(cfg, true) },
		Modules:     loaded,
		Log:         s.log.logger(),
		BodyTemp:    true,
	}
	if core.TestOptions != nil {
		core.TestOptions(&opts)
	}
	gw, err := core.NewGateway(context.Background(), opts)
	if err != nil {
		return nil, err
	}
	if err = requiredModules(gw); err == nil {
		err = gw.Start()
	}
	if err == nil {
		err = inspects(gw)
	}
	if err != nil {
		gw.Stop()
		return nil, err
	}
	s.app = gw
	go signals(gw, s.log.logger())
	return s, nil
}

// signals serves a running gateway: SIGHUP, which Caddy ignores, reads rules.d
// again, and `schild cluster drain` stops the process as SIGTERM does.
func signals(gw *core.Gateway, log *slog.Logger) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go gw.ReloadOnSignal(ctx, hup)
	select {
	case <-gw.DrainRequested():
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			log.Error("the drain cannot stop the process", "err", err)
		}
	case <-gw.Stopped():
	}
}

// stopping takes a node of a group out of traffic before Caddy stops its
// apps. A reload stops the old config too, and the node stays in traffic then.
type stopping struct{ a *App }

// Handle runs before Caddy stops the apps of the config (event "stopping").
func (s stopping) Handle(context.Context, caddy.Event) error {
	if s.a.st != nil && caddy.Exiting() {
		s.a.st.app.DrainTraffic()
	}
	return nil
}

// requiredModules refuses a build no gateway can work with: without the hot path nothing
// checks the requests, and without the storage nothing is kept.
func requiredModules(gw *core.Gateway) error {
	if _, err := gw.RunningModules().FindRequired[hot_path.HotPath](); err != nil {
		return err
	}
	_, err := gw.RunningModules().FindRequired[storage.Storage]()
	return err
}

// inspects refuses a config whose gate cannot inspect requests. A node of a
// group that is out of service can: it answers 503 to the balancer.
func inspects(gw *core.Gateway) error {
	hotPath, err := gw.RunningModules().FindRequired[hot_path.HotPath]()
	if err != nil {
		return err
	}
	if !hotPath.Loaded() {
		return errors.New("the gate is not ready (no WAF instance loaded); see the log of schild")
	}
	return nil
}

// Stop does nothing yet. The HTTP app may still serve requests, so the
// state stays until Cleanup.
func (*App) Stop() error { return nil }

// Cleanup runs when the config ends or was refused. The states of the modules go after
// the gateway, which may use them until it has stopped.
func (a *App) Cleanup() error {
	err := a.giveGatewayBack()
	for _, f := range a.atConfigEnd {
		err = errors.Join(err, f())
	}
	return err
}

// giveGatewayBack stops the gateway when no other config uses it.
func (a *App) giveGatewayBack() error {
	if a.change != nil {
		a.change.Discard()
	}
	if a.st == nil {
		return nil
	}
	_, err := states.Delete(a.dataDir)
	return err
}

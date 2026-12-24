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

	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// states holds the running gateway of each data directory. The key is the
// directory alone: a reload with a changed schild.yaml finds the gateway that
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

// check checks the schild.yaml at path, also against the gateway that runs on
// its data directory. It starts and changes nothing.
func (a *App) check(path string) error {
	inst, err := a.read(path)
	if err != nil {
		return err
	}
	if err := core.ValidateCaddySite(inst.site, a.modules.Factories); err != nil {
		return fmt.Errorf("schild: %s: %w", path, err)
	}
	if err := caddy_config.CheckModuleListeners(inst.site, a.modules.Factories); err != nil {
		return fmt.Errorf("schild: %s: %w", path, err)
	}
	inst.dataDir = caddy_config.DataDir(inst.site, "")
	// Without Site the operator wrote the sites, and schild does not know them.
	if len(a.Site) > 0 {
		if err := (caddy_config.ConfigFor{Site: inst.site, DataDir: inst.dataDir, Loaded: a.modules.Factories}).CheckSites(a.Caddyfile); err != nil {
			return fmt.Errorf("schild: %s: %w", path, err)
		}
	}
	if g := running(inst.dataDir); g == nil && a.Caddyfile != nil && a.Caddyfile.Replaces != "" {
		err = errors.New("the gateway this Caddyfile was meant for does not run any more")
	} else if g == nil {
		err = store.Check(filepath.Join(inst.dataDir, "schild.db"))
	} else if err = inspects(g); err == nil {
		// The adapter sets Site, and makes the sites with it. Without it
		// the operator wrote them.
		a.change, err = g.CheckLoad(context.Background(), path, inst.cfg, a.Caddyfile, len(a.Site) == 0, a.modules)
	}
	if err != nil {
		return fmt.Errorf("schild: %s: %w", path, err)
	}
	a.inst = inst
	if a.change != nil {
		return a.hold()
	}
	return nil
}

func (a *App) read(path string) (*instance, error) {
	if len(a.Site) > 0 {
		return parseInstance(path, a.Site)
	}
	return loadInstance(path)
}

// Start is called by Caddy when it runs the config. With a gateway that runs there is nothing to do
// yet: another app of the config may still fail to start, and Caddy then
// keeps the old config (loaded).
func (a *App) Start() error {
	if a.inst == nil {
		return nil // no site behind schild
	}
	if err := a.checkWebsites(); err != nil {
		if a.st == nil {
			close(a.gateway.Started) // as hold does after an error
		}
		return fmt.Errorf("schild: %s: %w", a.inst.path, err)
	}
	if a.st != nil {
		return nil // a reload
	}
	return a.hold()
}

// checkWebsites refuses a config with a website on the listener of a module. Provision
// is too early: the websites are provisioned after it, and need this app for that.
func (a *App) checkWebsites() error {
	app, err := a.ctx.AppIfConfigured("http")
	if errors.Is(err, caddy.ErrNotConfigured) {
		return nil
	}
	if err != nil {
		return err
	}
	return caddy_config.CheckWebsitesOfCaddy(app.(*caddyhttp.App), a.modules.Factories)
}

// hold takes the gateway of the data directory from the pool, which starts it
// when none runs, and hands it to the other modules of the config.
func (a *App) hold() error {
	defer close(a.gateway.Started) // after an error too: nobody waits longer
	v, _, err := states.LoadOrNew(a.inst.dataDir, func() (caddy.Destructor, error) {
		return newState(a.inst, a.Caddyfile, a.modules, a.log)
	})
	if err != nil {
		return fmt.Errorf("schild: %s: %w", a.inst.path, err)
	}
	a.st = v.(*state)
	// At a reload the new modules take over later (loaded), but the handlers of this
	// config are bound now.
	ofConfig := a.st.app.RunningModules()
	if a.change != nil {
		ofConfig = a.change.Modules()
	}
	hotPath, err := modules.FindRequired[hot_path.HotPath](ofConfig)
	if err != nil {
		return err
	}
	a.gateway.HotPath = hotPath
	with, err := modules.FindOrAbsent(a.st.app.RunningModules(), cluster.Alone)
	if err != nil {
		return err
	}
	if g := with.Group(); g != nil && g.Files() != nil {
		a.gateway.Group = g.Files()
	}
	return nil
}

// loaded takes over the settings and the log of the config. Caddy calls it
// when every app of the config has started, before it ends the old config.
type loaded struct{ a *App }

// Handle runs once every app of the config has started (event "started").
func (l loaded) Handle(ctx context.Context, _ caddy.Event) error {
	a := l.a
	if a.inst == nil {
		return nil
	}
	a.st.log.set(a.log)
	if a.change == nil {
		a.st.app.FirstConfigRuns(ctx)
		return nil
	}
	return a.change.Apply(ctx)
}

func newState(inst *instance, file *caddy_config.Caddyfile, loaded core.LoadedModules, log *slog.Logger) (*state, error) {
	s := new(state)
	s.log.set(log)
	opts := core.Options{
		ConfigPath:  inst.path,
		ConfigBytes: inst.cfg,
		Caddyfile:   file,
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
	if _, err := modules.FindRequired[hot_path.HotPath](gw.RunningModules()); err != nil {
		return err
	}
	_, err := modules.FindRequired[storage.Storage](gw.RunningModules())
	return err
}

// inspects refuses a config whose gate cannot inspect requests. A node of a
// group that is out of service can: it answers 503 to the balancer.
func inspects(gw *core.Gateway) error {
	hotPath, err := modules.FindRequired[hot_path.HotPath](gw.RunningModules())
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
	_, err := states.Delete(a.inst.dataDir)
	return err
}

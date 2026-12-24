package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// Every Caddyfile reaches the gateway in a Caddy config: from the adapter
// (schild run, schild reload) or from a module that changes its site
// blocks (LoadSiteBlocks). The module schild checks it before Caddy starts the
// config (CheckLoad), and puts it in force when the whole config runs (Apply).

// caddyStorage is SchildCore.CaddyStorage: the one of the Caddyfile, or that below the data
// directory.
func (gw *Gateway) caddyStorage() string {
	if ing, _ := gw.PrepareIngress(); ing != nil && ing.StorageRoot != "" {
		return ing.StorageRoot
	}
	return caddy_config.DefaultStorage(gw.dataDir)
}

// configFor is what a config with the settings cfg and the modules loaded is made and
// checked for: it takes the place of the one that runs.
func (gw *Gateway) configFor(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) caddy_config.ConfigFor {
	return caddy_config.ConfigFor{Site: cfg, DataDir: gw.dataDir, Loaded: loaded, RunningJSON: gw.ingress.Now().JSON, RunningWebsites: gw.Websites()}
}

// logWarningsOfModules says what the modules found in the config of a reload. The command
// has printed its warnings, but only here a module can compare with the config that runs.
func (gw *Gateway) logWarningsOfModules(warnings []string) {
	for _, w := range warnings {
		gw.log.Warn("the config of Caddy", "warning", w)
	}
}

// checkUpstream lets the modules of a reload check the config of a gateway without a
// Caddyfile.
func (gw *Gateway) checkUpstream(next *config.Site, loaded map[string]modules.SchildServiceFactory) error {
	warnings, err := caddy_config.CheckUpstreamReload(gw.configFor(gw.Config(), gw.modules.Load().factories), gw.configFor(next, loaded))
	gw.logWarningsOfModules(warnings)
	return err
}

// checkLoaded checks the Caddyfile of a config that shall take the place of
// the running one. loaded are the modules of that config. Called while the
// changes are paused.
func (gw *Gateway) checkLoaded(cfg *config.Site, file *caddy_config.Caddyfile, loaded map[string]modules.SchildServiceFactory) (*caddy_config.CheckedCaddyfile, error) {
	running := gw.ingress.Now()
	if running.JSON == nil || gw.leaving.Load() {
		return nil, errors.New("ingress: this gateway is starting or stopping")
	}
	if file.Replaces != "" && file.Replaces != running.SHA {
		return nil, errors.New("ingress: another Caddyfile was loaded in the meantime, run the command again")
	}
	if file.Replaces == "" {
		if err := file.CheckFiles(cfg.Ingress.Caddyfile, gw.dataDir, running, gw.modules.Load().loadingSiteBlocks()); err != nil {
			return nil, err
		}
	}
	n, err := gw.configFor(cfg, loaded).CheckCaddyfileOf(file)
	if err != nil {
		return nil, err
	}
	gw.logWarningsOfModules(n.WarningsOfModules)
	if err := running.CheckSameStorage(n.Ingress); err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	return n, nil
}

// putInForce takes the websites of n over once Caddy runs it.
func (gw *Gateway) putInForce(n *caddy_config.CheckedCaddyfile) {
	gw.UseWebsites(n.Websites)
	gw.ingress.Set(n)
}

// FirstConfigRuns: Caddy runs the config this gateway started with.
func (gw *Gateway) FirstConfigRuns(ctx context.Context) {
	cfg := gw.Config()
	if gw.first == nil {
		gw.log.Info("schild running", append([]any{"profile", cfg.Profile, "proxy", cfg.Listen.Proxy, "upstream", cfg.Upstream.URL,
			"metrics", cfg.Listen.Metrics, "version", buildinfo.String(), "caddy", caddymodule.CaddyVersion()}, gw.listenersOfModules()...)...)
		return
	}
	n := gw.first
	gw.recordCaddyfile(ctx, n)
	gw.ingress.Set(n)
	gw.logIngressRuns(cfg, n.Ingress)
}

func (gw *Gateway) logIngressRuns(cfg *config.Site, ing *caddy_config.Ingress) {
	var names []string
	for _, s := range ing.Check.Sites {
		names = append(names, s.Name())
	}
	gw.log.Info("schild running as ingress", append([]any{"profile", cfg.Profile, "caddyfile", cfg.Ingress.Caddyfile,
		"storage", ing.StorageRoot, "sites", strings.Join(names, "; "), "metrics", cfg.Listen.Metrics,
		"version", buildinfo.String(), "caddy", caddymodule.CaddyVersion()}, gw.listenersOfModules()...)...)
}

// listenersOfModules are the addresses the modules listen on, for the log: each after the name
// of its module.
func (gw *Gateway) listenersOfModules() (args []any) {
	set := gw.modules.Load()
	for _, id := range set.ids {
		if m, ok := set.factories[id].(modules.ProvidesOwnListener); ok {
			if l := m.OwnListener(); l.Opens {
				args = append(args, strings.TrimPrefix(id, "schild."), l.Address)
			}
		}
	}
	return args
}

// loadThroughCaddy gives Caddy the whole config with n in it. The module
// schild checks n again and puts it in force.
func (gw *Gateway) loadThroughCaddy(n *caddy_config.CheckedCaddyfile, replaces string) error {
	var m map[string]any
	if err := json.Unmarshal(n.Ingress.JSON, &m); err != nil {
		return err
	}
	cfgJSON, err := caddy_config.AddSchild(m, gw.opts.ConfigPath, gw.settingsFile(), gw.dataDir, n.Caddyfile(replaces), gw.modules.Load().settings)
	if err != nil {
		return err
	}
	return gw.opts.Load(cfgJSON)
}

package caddyplugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
)

func init() {
	caddy.RegisterModule(new(App))
}

// App is the Caddy app module schild (ctx.App("schild")): the schild.yaml of
// one Caddy config and its hold on the running state (state.go). It gives the
// http.handlers.schild handlers the gate.
//
// Provision only checks, so `caddy validate` opens no store; at a reload it
// takes hold of the gateway that runs. Start starts the gateway when none
// runs. A reload changes the running one once Caddy says that the whole config
// has started (loaded). Cleanup lets go of it.
type App struct {
	// ConfigFile is the path of the schild.yaml. Empty: the one the
	// directives name, else $SCHILD_CONFIG, else /etc/schild/schild.yaml.
	ConfigFile string `json:"config_file,omitempty"`
	// Site is the content of the schild.yaml as JSON
	// (contracts/config/schild.schema.json). `--adapter schild` sets it, so
	// a config holds the settings it was checked with. Empty: ConfigFile is
	// read at the load.
	Site json.RawMessage `json:"site,omitempty"`
	// Caddyfile is the Caddyfile that gave the sites of the config.
	// `--adapter schild` sets it when the schild.yaml names one.
	Caddyfile *caddy_config.Caddyfile `json:"caddyfile,omitempty"`
	// ModulesRaw are the settings of the modules of Schild. Every module of the build
	// runs, one that is not named here with its defaults.
	ModulesRaw caddy.ModuleMap `json:"modules,omitempty" caddy:"namespace=schild"`

	modules core.LoadedModules
	// atConfigEnd gives back what the modules took for this config. Cleanup runs it.
	atConfigEnd []func() error
	ctx         caddy.Context
	log         *slog.Logger
	inst        *instance // nil until it is checked
	st          *state    // the running gateway, given back in Cleanup
	// change takes the settings over into a gateway that runs. nil: this
	// config starts it.
	change *core.SiteChange
	// gateway is st for the handlers, the listeners and the storage.
	gateway gateway_of_config.Gateway
}

// CaddyModule gives the app its name in the config, schild.
func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild", New: func() caddy.Module { return new(App) }}
}

// Provision checks the config and starts nothing. A config that names a schild.yaml
// runs it, with or without a site behind schild. Otherwise the directives
// name it (Acquire).
func (a *App) Provision(ctx caddy.Context) error {
	a.ctx, a.log = ctx, ctx.Slogger()
	a.gateway.Started = make(chan struct{})
	if err := a.loadModules(ctx); err != nil {
		return err
	}
	if caddy.Exiting() {
		return errors.New("schild: the process stops, it takes no new config")
	}
	events, err := ctx.App("events")
	if err != nil {
		return err
	}
	if err := events.(*caddyevents.App).On("started", loaded{a}); err != nil {
		return err
	}
	if err := events.(*caddyevents.App).On("stopping", stopping{a}); err != nil {
		return err
	}
	if a.ConfigFile == "" && len(a.Site) == 0 {
		return nil
	}
	return a.check(resolveConfigPath(a.ConfigFile))
}

// Acquire gives the handlers of the config their gateway. Caddy provisions the handlers
// of a config one after the other and before it starts the apps.
func (a *App) Acquire(config string) (*gateway_of_config.Gateway, error) {
	if config == "" {
		config = a.ConfigFile
	}
	path := resolveConfigPath(config)
	if a.inst == nil {
		if err := a.check(path); err != nil {
			return nil, err
		}
	}
	if path != a.inst.path {
		return nil, fmt.Errorf("schild: one Caddy runs one schild.yaml, this config names %s and %s", a.inst.path, path)
	}
	a.gateway.OwnSites = len(a.Site) == 0
	return &a.gateway, nil
}

// instance is one parsed schild.yaml: its resolved path and the exact bytes
// read. The check and the running state both use these bytes.
type instance struct {
	path    string
	cfg     []byte
	site    *config.Site
	dataDir string
}

// loadInstance reads the schild.yaml that configOpt names (resolveConfigPath)
// once and checks it with config.ParseSite.
func loadInstance(configOpt string) (*instance, error) {
	path := resolveConfigPath(configOpt)
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	b, readErr := io.ReadAll(io.LimitReader(f, contract.MaxConfigBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(b) > contract.MaxConfigBytes {
		return nil, fmt.Errorf("%s: config file exceeds %d bytes", path, contract.MaxConfigBytes)
	}
	return parseInstance(path, b)
}

// parseInstance is the instance of the content b of the schild.yaml at path.
func parseInstance(path string, b []byte) (*instance, error) {
	site, err := config.ParseSite(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &instance{path: path, cfg: b, site: site}, nil
}

// resolveConfigPath turns configOpt ("" = $SCHILD_CONFIG, else
// config.SitePathDefault) into an absolute, cleaned path with symlinks
// evaluated where the file exists. When EvalSymlinks fails (file missing,
// broken link) the cleaned absolute path is returned so the caller's read or
// error names the path the operator gave.
func resolveConfigPath(configOpt string) string {
	path := configOpt
	if path == "" {
		path = os.Getenv(config.SitePathEnv)
	}
	if path == "" {
		path = config.SitePathDefault
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	path = filepath.Clean(path)
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return filepath.Clean(real)
	}
	return path
}

var (
	_ caddy.App                         = (*App)(nil)
	_ caddy.Provisioner                 = (*App)(nil)
	_ caddy.CleanerUpper                = (*App)(nil)
	_ gateway_of_config.GatewayProvider = (*App)(nil)
)

package caddyplugin

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/gate"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
)

func init() {
	caddy.RegisterModule(App{})
}

// App is the Caddy app module schild (ctx.App("schild")). It has no
// configuration of its own: the `schild` directive of a site block names the
// schild.yaml of the instance (`config <path>`, default $SCHILD_CONFIG, else
// /etc/schild/schild.yaml), and this module hands the gate of that instance
// to the http.handlers.schild handlers of the config.
//
// The instances live in shared, a caddy.UsagePool of the whole process, so a
// config load shares or replaces the instance of an earlier load and releases
// it when the last handler of the config is cleaned up (caddy reload / stop).
type App struct{}

// CaddyModule implements caddy.Module.
func (App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild", New: func() caddy.Module { return new(App) }}
}

// Provision implements caddy.Provisioner. There is nothing to do here: the
// instances are acquired per http.handlers.schild handler (Acquire) and
// released when that handler is cleaned up.
func (App) Provision(caddy.Context) error { return nil }

// Validate implements caddy.Validator.
func (App) Validate() error { return nil }

// Cleanup implements caddy.CleanerUpper. The pool entries are released by the
// handlers that acquired them; a cleanup of this module has nothing left to
// do.
func (App) Cleanup() error { return nil }

// Start implements caddy.App. The Schild instances are started when a handler
// acquires them (app.Session.Start) and stopped when the last one releases
// them; starting the app module starts nothing of its own.
func (App) Start() error { return nil }

// Stop implements caddy.App. Nothing to do: the handlers' Cleanup released the
// instances before Caddy stopped the apps.
func (App) Stop() error { return nil }

// Acquire implements caddymod.ExternalProvider: one http.handlers.schild
// handler takes a hold on the gate of the Schild instance config names.
func (App) Acquire(ctx caddy.Context, config string) (caddymod.ExternalGate, error) {
	return shared.acquire(ctx, config)
}

// shared is the one provider of this process: the caddy.UsagePool of the
// Schild instances and the index of the current instance per data directory.
var shared = &provider{
	pool:    caddy.NewUsagePool(),
	current: map[string]poolKey{},
}

// poolKey identifies the Schild instance of one schild.yaml content and data
// directory. A reload that names the same file with the same content shares
// the instance; another file, or changed content, is another instance.
type poolKey struct {
	// Config is the absolute path of the schild.yaml.
	Config string
	// Digest is the SHA-256 of the file content.
	Digest [sha256.Size]byte
	// DataDir is the resolved data directory (SCHILD_DATA_DIR, else
	// storage.path).
	DataDir string
}

// provider owns the UsagePool and the index of the current instance per data
// directory. One instance per data directory runs at a time: its listeners
// (dashboard, metrics, agent API, ...) and SQLite file belong to the
// directory.
type provider struct {
	mu      sync.Mutex
	pool    *caddy.UsagePool
	current map[string]poolKey // data dir -> key of the running instance
}

// acquire is one handler's hold on the instance of configOpt ("" = default
// schild.yaml). Every successful call is paired with a Release by the
// handler's Cleanup.
func (p *provider) acquire(_ caddy.Context, configOpt string) (caddymod.ExternalGate, error) {
	key, path, err := instanceKey(configOpt)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// LoadOrNew increments the use count when the instance of this key runs,
	// or builds it (the callback). The callback stops the instance of another
	// key on the same data directory first: the listeners of the directory
	// must be free, and two instances must not share one SQLite file.
	v, _, err := p.pool.LoadOrNew(key, func() (caddy.Destructor, error) {
		return p.build(key, path)
	})
	if err != nil {
		return nil, fmt.Errorf("schild: %s: %w", path, err)
	}
	s, ok := v.(*app.Session)
	if !ok || s == nil {
		return nil, fmt.Errorf("schild: %s: unexpected pool value %T", path, v)
	}
	return &gateUse{p: p, key: key, session: s}, nil
}

// build constructs the Schild instance of key and starts it (listeners,
// loops). Called by the UsagePool while no other instance of this key exists.
func (p *provider) build(key poolKey, path string) (caddy.Destructor, error) {
	p.stopOther(key.DataDir, key)
	s, err := app.NewSession(context.Background(), app.SessionOptions{
		ConfigPath: path,
		Log:        logger(),
		BodyTemp:   true,
	})
	if err != nil {
		return nil, err
	}
	if err := s.Start(); err != nil {
		_ = s.Cleanup()
		return nil, err
	}
	p.current[key.DataDir] = key
	return s, nil
}

// stopOther stops the instance of dataDir under another key (a reload named
// another schild.yaml, or the file changed). Its pool entry stays until the
// last handler of the old config releases it (Delete); Cleanup is idempotent.
func (p *provider) stopOther(dataDir string, key poolKey) {
	old, ok := p.current[dataDir]
	if !ok || old == key {
		return
	}
	p.pool.Range(func(k, v any) bool {
		if k != old {
			return true
		}
		if d, ok := v.(caddy.Destructor); ok {
			_ = d.Destruct()
		}
		return false
	})
	delete(p.current, dataDir)
}

// release drops one hold on key. Delete runs the Destruct of the pool (the
// session's Cleanup) when the last hold is gone.
func (p *provider) release(key poolKey) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.pool.Delete(key); err != nil {
		return err
	}
	if _, ok := p.pool.References(key); !ok && p.current[key.DataDir] == key {
		delete(p.current, key.DataDir)
	}
	return nil
}

// gateUse is one http.handlers.schild handler's hold on the gate of a
// Session. It implements caddymod.ExternalGate.
type gateUse struct {
	p       *provider
	key     poolKey
	session *app.Session
}

// Gate is the gate the handler serves.
func (u *gateUse) Gate() (*gate.Gate, error) { return u.session.Gate() }

// Validate checks that the instance can serve (gate and WAF ready).
func (u *gateUse) Validate() error { return u.session.Validate() }

// Release drops this handler's hold (caddy.UsagePool: Delete).
func (u *gateUse) Release() error { return u.p.release(u.key) }

// logger is the slog logger of the Schild instances of the plugin. It is
// not the logger of the Caddy config that acquired the instance: an instance
// may be shared across reloads and outlive the config that started it, and
// Caddy closes the log writers of a config when it is unloaded. Writes to
// stderr; SCHILD_LOG_LEVEL (debug, info, warn, error) and SCHILD_LOG_FORMAT
// (text, json) tune it, as for schild(1).
func logger() *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(os.Getenv("SCHILD_LOG_LEVEL")) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if strings.ToLower(os.Getenv("SCHILD_LOG_FORMAT")) == "text" {
		h = slog.NewTextHandler(os.Stderr, opts)
	} else {
		h = slog.NewJSONHandler(os.Stderr, opts)
	}
	return slog.New(h).With("component", "schild")
}

// instanceKey resolves the schild.yaml of configOpt ("" = $SCHILD_CONFIG,
// else /etc/schild/schild.yaml, as app.LoadConfig) and returns its pool key
// and its path. The data directory is app.DataDir (SCHILD_DATA_DIR, else
// storage.path).
func instanceKey(configOpt string) (key poolKey, path string, err error) {
	path = configOpt
	if path == "" {
		path = os.Getenv(config.SitePathEnv)
	}
	if path == "" {
		path = config.SitePathDefault
	}
	if abs, aerr := filepath.Abs(path); aerr == nil {
		path = abs
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return poolKey{}, path, err
	}
	cfg, err := config.ParseSite(b)
	if err != nil {
		return poolKey{}, path, err
	}
	dir := app.DataDir(cfg, "")
	return poolKey{Config: path, Digest: sha256.Sum256(b), DataDir: dir}, path, nil
}

var (
	_ caddy.Module              = App{}
	_ caddy.Provisioner         = App{}
	_ caddy.Validator           = App{}
	_ caddy.CleanerUpper        = App{}
	_ caddy.App                 = App{}
	_ caddymod.ExternalProvider = App{}
	_ caddymod.ExternalGate     = (*gateUse)(nil)
	_ caddy.Destructor          = (*app.Session)(nil)
)

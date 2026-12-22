package caddyplugin

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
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
	current: map[string]activeEntry{},
}

// poolKey identifies the Schild instance of one schild.yaml content and data
// directory. A reload that names the same file with the same content shares
// the instance; another file, or changed content, is another instance.
type poolKey struct {
	// Config is the resolved (cleaned, symlinks evaluated where possible)
	// path of the schild.yaml.
	Config string
	// Digest is the SHA-256 of the exact bytes the instance was built from:
	// the file is read once, its digest and the config both come from those
	// bytes (no time-of-check / time-of-use gap).
	Digest [sha256.Size]byte
	// DataDir is the resolved data directory (SCHILD_DATA_DIR, else
	// storage.path).
	DataDir string
}

// activeEntry is the instance that currently serves a data directory: the
// pool key it was built under and the session itself. It exists so the
// provider can stop that session without ranging over the UsagePool (Range
// holds the pool's read lock while Destruct runs, and Destruct may block on
// other work).
type activeEntry struct {
	key     poolKey
	session *app.Session
	// cfg is the exact schild.yaml content the session was built from, kept
	// so a failed reload can restore the previous session without re-reading
	// a file that may have changed since.
	cfg []byte
}

// provider owns the UsagePool and the index of the current instance per data
// directory. One instance per data directory runs at a time: its listeners
// (dashboard, metrics, agent API, ...) and SQLite file belong to the
// directory.
//
// mu serializes Acquire/Release (and the build/rollback inside them) for the
// whole process. It is a plain mutex and is never taken by a pool callback
// (construct runs with mu held by acquire, which is the same goroutine) and
// never by Destruct.
type provider struct {
	mu      sync.Mutex
	pool    *caddy.UsagePool
	current map[string]activeEntry // data dir -> the instance serving it
}

// instance is one parsed schild.yaml: its resolved path, the exact bytes read
// and their digest. Read once; the digest and the config the session runs
// come from the same bytes.
type instance struct {
	path   string
	cfg    []byte
	digest [sha256.Size]byte
	site   *config.Site
}

// acquire is one handler's hold on the instance of configOpt ("" = default
// schild.yaml). Every successful call is paired with a Release by the
// handler's Cleanup.
func (p *provider) acquire(_ caddy.Context, configOpt string) (caddymod.ExternalGate, error) {
	inst, err := loadInstance(configOpt)
	if err != nil {
		return nil, err
	}
	key := poolKey{Config: inst.path, Digest: inst.digest, DataDir: app.DataDir(inst.site, "")}
	p.mu.Lock()
	defer p.mu.Unlock()
	// LoadOrNew increments the use count when the instance of this key runs,
	// or builds it (the callback). The callback starts the instance of this
	// key, replacing the instance of another key on the same data directory
	// (its listeners and SQLite file belong to the directory).
	v, _, err := p.pool.LoadOrNew(key, func() (caddy.Destructor, error) {
		return p.build(key, inst)
	})
	if err != nil {
		return nil, fmt.Errorf("schild: %s: %w", inst.path, err)
	}
	s, ok := v.(*app.Session)
	if !ok || s == nil {
		// The pool value is not what this provider stored: drop the hold
		// (the pool's own Delete) before reporting the error, so the
		// refcount does not stay >0 on a foreign value.
		_, _ = p.pool.Delete(key)
		return nil, fmt.Errorf("schild: %s: unexpected pool value %T", inst.path, v)
	}
	return &gateUse{p: p, key: key, session: s}, nil
}

// build constructs the Schild instance of key and starts it (listeners,
// loops). Called by the UsagePool while no other instance of this key exists.
//
// A failed build must never leave the previous instance (the one serving the
// data directory) stopped while the new one is not running: the previous
// Caddy config would be left with a zombie gate. So the new config is fully
// validated first; when it does not conflict with the previous instance it
// starts first and the previous one is stopped afterwards; when it shares the
// data directory (ports, SQLite file) the previous one is stopped just for
// the bind and restarted from its saved config bytes if the new one fails.
func (p *provider) build(key poolKey, inst *instance) (caddy.Destructor, error) {
	if err := app.ValidateCaddySite(inst.site); err != nil {
		return nil, err
	}
	prev, hasPrev := p.current[key.DataDir]
	if !hasPrev || prev.key == key {
		return p.startFresh(key, inst)
	}
	if sharedEndpoint(prev.session, inst.site) {
		return p.swapSameEndpoints(key, inst, prev)
	}
	// No shared endpoint: the new instance can start beside the previous
	// one; the previous one is stopped (and the index moved) only after the
	// new one is up, so a failure leaves the previous config untouched.
	s, err := p.startSession(inst)
	if err != nil {
		return nil, err
	}
	// The previous session's pool entry stays until the last handler of the
	// old config releases it (Delete); Cleanup is idempotent, so stopping it
	// now is safe.
	_ = prev.session.Cleanup()
	p.current[key.DataDir] = activeEntry{key: key, session: s, cfg: inst.cfg}
	return s, nil
}

// startFresh builds and starts a session for inst (no previous instance of
// its data directory has to be kept alive) and records it as the current
// instance of that directory.
func (p *provider) startFresh(key poolKey, inst *instance) (caddy.Destructor, error) {
	s, err := p.startSession(inst)
	if err != nil {
		return nil, err
	}
	p.current[key.DataDir] = activeEntry{key: key, session: s, cfg: inst.cfg}
	return s, nil
}

// startSession builds a Session from the exact bytes of inst (so the digest
// in the pool key matches what runs) and starts it.
func (p *provider) startSession(inst *instance) (*app.Session, error) {
	s, err := app.NewSession(context.Background(), app.SessionOptions{
		ConfigPath:  inst.path,
		ConfigBytes: inst.cfg,
		Log:         logger(),
		BodyTemp:    true,
	})
	if err != nil {
		return nil, err
	}
	if err := s.Start(); err != nil {
		_ = s.Cleanup()
		return nil, err
	}
	return s, nil
}

// swapSameEndpoints replaces prev (same data dir, same listener endpoints)
// with the new instance of key. prev must release its ports and SQLite file
// before the new one binds them, so it is stopped first; if the new instance
// fails, prev is restarted from its saved config bytes so the previous Caddy
// config never keeps a stopped gate behind a live handler.
func (p *provider) swapSameEndpoints(key poolKey, inst *instance, prev activeEntry) (caddy.Destructor, error) {
	wasRunning := prev.session != nil && prev.session.Running()
	_ = prev.session.Cleanup()
	if prev.session != nil {
		<-prev.session.Done()
	}
	s, err := p.startSession(inst)
	if err != nil {
		if wasRunning {
			if rerr := p.restore(prev); rerr != nil {
				return nil, fmt.Errorf("%w (restore of the previous instance also failed: %v)", err, rerr)
			}
		}
		return nil, err
	}
	p.current[key.DataDir] = activeEntry{key: key, session: s, cfg: inst.cfg}
	return s, nil
}

// restore restarts the instance in e from its saved config bytes and makes it
// the current instance of its data directory again. It is called after a
// failed swap. Its error is the restore's failure (the previous config's
// handlers then hold a gate whose session is gone, which their next Validate
// reports); the caller reports both errors.
func (p *provider) restore(e activeEntry) error {
	inst := &instance{path: e.key.Config, cfg: e.cfg}
	site, err := config.ParseSite(e.cfg)
	if err != nil {
		return fmt.Errorf("previous config unreadable: %w", err)
	}
	inst.site = site
	s, err := p.startSession(inst)
	if err != nil {
		return err
	}
	// The restored session keeps e.key: the handlers of the old config still
	// share the pool entry of that key, and its digest is the digest of the
	// bytes it runs from (the same saved bytes, so the same digest). The
	// pool value is replaced with the restored session (the pool still held
	// the closed one), keeping the reference count of the holds.
	refs, held := p.pool.References(e.key)
	if held && refs > 0 {
		// Drop the closed value (refs 1 -> 0 destructs the old session, a
		// no-op: Cleanup is idempotent), then store the restored one with
		// the same number of holds. Under p.mu no other acquire/release of
		// this provider runs in between.
		if _, err := p.pool.Delete(e.key); err == nil {
			for i := 0; i < refs; i++ {
				p.pool.LoadOrStore(e.key, s)
			}
		}
	}
	p.current[e.key.DataDir] = activeEntry{key: e.key, session: s, cfg: e.cfg}
	return nil
}

// release drops one hold on key. Delete runs the Destruct of the pool (the
// session's Cleanup) when the last hold is gone. When the pool entry of key
// is gone, the index entry of its data directory is dropped too: the session
// is either the pool's own value (destructed by Delete) or a restored one
// that restore put in the pool as the value of that key.
func (p *provider) release(key poolKey) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.pool.Delete(key); err != nil {
		return err
	}
	if e, ok := p.current[key.DataDir]; ok && e.key == key {
		if _, stillHeld := p.pool.References(key); !stillHeld {
			delete(p.current, key.DataDir)
		}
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
	inst, err := loadInstance(configOpt)
	if err != nil {
		return poolKey{}, inst.path, err
	}
	return poolKey{Config: inst.path, Digest: inst.digest, DataDir: app.DataDir(inst.site, "")}, inst.path, nil
}

// loadInstance resolves configOpt to an absolute, cleaned path (symlinks
// evaluated when the file exists), reads the file once, validates it with
// config.ParseSite and returns the exact bytes together with their digest.
//
// The resolved path keeps the pool key stable when the same file is named
// through a symlink or a non-clean path; the digest and the config the
// session runs both come from the one read (no second read: a reload that
// changes the file in between can never build an instance whose key names
// other bytes than those the instance loaded).
func loadInstance(configOpt string) (*instance, error) {
	path := resolveConfigPath(configOpt)
	f, err := os.Open(path)
	if err != nil {
		return &instance{path: path}, err
	}
	b, readErr := io.ReadAll(io.LimitReader(f, contract.MaxConfigBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return &instance{path: path}, readErr
	}
	if closeErr != nil {
		return &instance{path: path}, closeErr
	}
	if len(b) > contract.MaxConfigBytes {
		return &instance{path: path}, fmt.Errorf("%s: config file exceeds %d bytes", path, contract.MaxConfigBytes)
	}
	site, err := config.ParseSite(b)
	if err != nil {
		return &instance{path: path}, fmt.Errorf("%s: %w", path, err)
	}
	return &instance{path: path, cfg: b, digest: sha256.Sum256(b), site: site}, nil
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

// sharedEndpoint reports whether the session of prev and the new site share
// a listener endpoint: the same data directory (always when data dirs are
// equal, which is the case this is called in) and any address both would
// bind. Two sessions that share an address cannot run side by side (the
// second bind fails), so the old one has to release it first.
func sharedEndpoint(prev *app.Session, site *config.Site) bool {
	if prev == nil || prev.App == nil {
		return true
	}
	old := prev.App.Config()
	if old == nil || site == nil {
		return true
	}
	oldAddrs := []string{old.Listen.Metrics, old.Listen.Health}
	if *old.Dashboard.Enabled {
		oldAddrs = append(oldAddrs, old.Listen.Dashboard)
	}
	if old.AgentAPI.On() {
		oldAddrs = append(oldAddrs, old.AgentAPI.Listen)
	}
	if old.IntegrationAPI.Enabled {
		oldAddrs = append(oldAddrs, old.IntegrationAPI.Listen)
	}
	newAddrs := []string{site.Listen.Metrics, site.Listen.Health}
	if *site.Dashboard.Enabled {
		newAddrs = append(newAddrs, site.Listen.Dashboard)
	}
	if site.AgentAPI.On() {
		newAddrs = append(newAddrs, site.AgentAPI.Listen)
	}
	if site.IntegrationAPI.Enabled {
		newAddrs = append(newAddrs, site.IntegrationAPI.Listen)
	}
	return overlap(oldAddrs, newAddrs)
}

func overlap(a, b []string) bool {
	for _, x := range a {
		if x == "" {
			continue
		}
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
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

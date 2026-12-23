//go:build !release

// Package apptest assembles a complete schild (core.NewGateway) with a test backend
// for integration and API contract tests. TEST ONLY.
//
// # Which test may run in parallel
//
// The tests of internal/core wait for real time most of the time, so they
// run in parallel where nothing of the process is theirs alone. A test
// function calls core.Parallel(t) as its first statement (never t.Parallel
// itself, see there for the reason) unless one of these holds, for the test
// itself or for a helper it calls:
//
//   - It starts the embedded Caddy (Options.Listeners) or reads a Caddyfile
//     (Options.Caddyfile). A process has one Caddy, and the check of a
//     Caddyfile binds a gate for a moment. New refuses both in a parallel
//     test.
//   - It changes something of the package: a hook or a time of package core
//     (the functions core.Set..., core.OneGroupHashKey, core.StartAsBuildBefore
//     and variables such as loopRestart). These are for every gateway of the
//     process.
//   - It changes the process: t.Setenv, os.Chdir, TMPDIR.
//   - It measures: it counts what happens in a window of real time, has an
//     upper bound for a duration, or reads the memory or CPU of the process.
//     Other tests that run next to it take the CPU it counts on.
//
// Go runs the sequential tests first, one after the other, and the
// parallel ones after them, so a test that stays sequential never meets a
// parallel one. A test that stays sequential for a reason its code does not
// show says so in a comment ("Not parallel: ...").
//
// What a parallel test may rely on: a directory of its own (t.TempDir), a
// port of its own until it ends (FreeAddr), and state on its own *core.Gateway
// (methods such as Gateway.SetClocks are fine).
package apptest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	_ "github.com/deutschland-schild/schild/gateway/caddyplugin/standard" // the modules and the adapter
	"github.com/deutschland-schild/schild/gateway/internal/apptest/module_settings"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	geo "github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
)

// Harness is a running schild with a test backend.
type Harness struct {
	T       testing.TB
	Gateway *core.Gateway
	Backend *httptest.Server
	Proxy   *httptest.Server
	Dash    *httptest.Server
	Client  *http.Client
	CSRF    string
	Dir     string
	Hits    atomic.Int64
	// Addresses in listener mode.
	ProxyAddr, DashAddr, MetricsAddr string
	// AgentAddr is the listener of the agent API with Listeners (FEAT-13, ADR-0007: on
	// by default, so every harness needs a port of its own).
	AgentAddr string
	// IngressAddr is 127.0.0.1:{port} of Options.Caddyfile.
	IngressAddr string
	done        chan error
	startErr    error // of a start that was refused (Options.StartFails)
	closed      bool
	endModules  func() // of core.NewGateway, without Listeners
	cancel      context.CancelFunc
	Password    string
	// ModuleSettings are those of Options for the next Reload.
	ModuleSettings map[string]string
	// ownSettings is what the harness itself sets, for modules that are not in
	// ModuleSettings.
	ownSettings map[string]string
	// SetupCode is the one of the first start, "" with a password or a reset.
	SetupCode string
	// NewErr is the error of core.NewGateway with Options.NewFails.
	NewErr error
}

// Options tune the harness.
type Options struct {
	// Mode observe runs the test profile, the one way left to block nothing
	// (ADR-0004); "" and autoblock are every other gateway.
	Mode    string
	Profile string // "" or test
	Extra   string // appended YAML
	// Rules are YAML lines under rules: (two spaces deep), e.g.
	// "  crs: {state: detect}\n". The harness adds local.dir <dir>/rules.d
	// and crowdsec.auto_update false unless they name local or crowdsec;
	// {rules.d} stands for <dir>/rules.d.
	Rules string
	// ModuleSettings is the JSON of modules by their name (apps.schild.modules), e.g.
	// "export". A test with Listeners may change Harness.ModuleSettings before a Reload.
	ModuleSettings map[string]string
	// Listeners starts the gateway through Caddy, as the binary does, with
	// real listeners (sites, dashboard, metrics) on free ports instead of
	// in-process handlers.
	Listeners bool
	// SentCaddyfile is a Caddyfile an older version kept in the data
	// directory; {port} and {backend} as in Caddyfile.
	SentCaddyfile string
	// Dir reuses a directory (restart tests).
	Dir string
	// Caddyfile switches to ingress mode (ADR-0014): the text is written to
	// <dir>/Caddyfile with {backend} replaced by the backend's host:port and
	// {port} by a free port (Harness.IngressAddr); listen.proxy and upstream
	// are left out.
	Caddyfile string
	// CoreOnly runs the gateway with the modules it needs to start with the
	// settings as they are by default, and no other (not with Listeners).
	CoreOnly bool
	// Without leaves this module out of the build (not with Listeners).
	Without string
	// BotsNow is the clock of the bot engine (age of the range snapshots);
	// nil: a time inside the 30 days of the shipped snapshot, so tests of
	// verification do not depend on the day they run.
	BotsNow func() time.Time
	// StartFails: the test expects the start to be refused. Stop returns
	// its error, and there is no Gateway.
	StartFails bool
	// NewFails: the test expects core.NewGateway to refuse the start; the harness
	// then holds its error (NewErr) and nothing runs.
	NewFails bool
	// BeforeLoops runs on the gateway after core.NewGateway and before its loops start:
	// a test sets a hook there that the first round of a loop has to meet.
	BeforeLoops func(gw *core.Gateway)
}

// FreeAddr returns a 127.0.0.1 address for a listener of the gateway, which
// binds it later (testport: nobody takes the port in between).
func FreeAddr(t testing.TB) string {
	t.Helper()
	return testport.Free(t)
}

// ShortDir is a t.TempDir whose path is short enough for the admin socket of
// Caddy in the data directory below it.
func ShortDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "st")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

const password = "korrekt-pferd-batterie"

// New starts a harness.
func New(t testing.TB, o Options) *Harness {
	t.Helper()
	if o.Mode == "observe" {
		o.Profile = "test"
	}
	if o.Listeners || o.Caddyfile != "" {
		// A process has one Caddy. Setenv panics in a
		// parallel test, which is the check wanted here (see the package
		// comment).
		t.Setenv("SCHILD_TEST_USES_CADDY", "1")
	}
	h := &Harness{T: t, Dir: o.Dir, Password: password, ModuleSettings: o.ModuleSettings}
	switch {
	case h.Dir != "":
	case o.Listeners:
		h.Dir = ShortDir(t)
	default:
		h.Dir = t.TempDir()
	}
	proxyAddr, dashAddr, metricsAddr := "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	if o.Listeners {
		proxyAddr, dashAddr, metricsAddr = FreeAddr(t), FreeAddr(t), FreeAddr(t)
	}
	h.ProxyAddr, h.DashAddr, h.MetricsAddr = proxyAddr, dashAddr, metricsAddr
	if _, own := o.ModuleSettings["agentapi"]; o.Listeners && !own {
		h.AgentAddr = FreeAddr(t)
	}
	h.Backend = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.Hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "app ok")
	}))
	geoDatabase := filepath.Join(h.Dir, "geo", "geo.mmdb")
	if err := geo.WriteFixture(geoDatabase); err != nil {
		t.Fatal(err)
	}
	h.setModuleSettings(o, geoDatabase)
	// Tests never reach the real hub; a test that wants updates sets its own
	// crowdsec section in Rules. rules.d lies in the test's directory.
	rulesYAML := "\nrules:\n" + strings.ReplaceAll(o.Rules, "{rules.d}", strconv.Quote(filepath.Join(h.Dir, "rules.d")))
	if !strings.Contains(o.Rules, "crowdsec:") {
		rulesYAML += "  crowdsec: {auto_update: false}\n"
	}
	if !strings.Contains(o.Rules, "local:") {
		rulesYAML += fmt.Sprintf("  local: {dir: %q}\n", filepath.Join(h.Dir, "rules.d"))
	}
	o.Extra += rulesYAML
	yaml := h.yaml(o, dashAddr, metricsAddr)
	cfgPath := filepath.Join(h.Dir, "schild.yaml")
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if os.Getenv("SCHILD_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	var gw *core.Gateway
	var err error
	loaded := caddyplugin.Modules()
	if o.Listeners {
		gw, err = h.startCaddy(ctx, cfgPath, []byte(yaml), log, o)
		if o.StartFails {
			if err == nil {
				t.Error("the gateway started, the test expects it to refuse")
			}
			h.closed, h.startErr = true, err
			t.Cleanup(h.Backend.Close)
			return h
		}
	} else {
		if o.CoreOnly {
			loaded = needed()
		}
		delete(loaded, o.Without)
		var forConfig core.LoadedModules
		if forConfig, h.endModules, err = oneConfig(t, loaded, h.AllModuleSettings()); err == nil {
			gw, err = core.NewGateway(ctx, core.Options{ConfigPath: cfgPath, Modules: forConfig, Log: log, NoListeners: true, BotsNow: botsNow(o)})
		}
	}
	if o.NewFails {
		cancel()
		h.endModules()
		h.Backend.Close()
		if err == nil {
			t.Fatal("core.NewGateway started, the test expects it to refuse")
		}
		h.NewErr = err
		return h
	}
	if err != nil {
		t.Fatal(err)
	}
	h.Gateway, h.SetupCode = gw, gw.SetupCode()
	if !o.Listeners {
		gw.Events.Validate = true
		if o.BeforeLoops != nil {
			o.BeforeLoops(gw)
		}
		gw.Loops(ctx)
	}
	backendURL := h.Backend.URL
	forward := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequest(r.Method, backendURL+r.URL.RequestURI(), r.Body)
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
	h.Proxy = httptest.NewServer(gw.Gate.Handler(forward))
	h.Dash = httptest.NewServer(h.dashboard(gw))
	jar, _ := cookiejar.New(nil)
	h.Client = &http.Client{Jar: jar}
	t.Cleanup(h.Close)
	return h
}

type runningDashboard interface {
	dashboard.Pages
	Handler() http.Handler
}

// dashboard answers with the dashboard of the config that runs, 404 in a build
// without it.
func (h *Harness) dashboard(gw *core.Gateway) http.Handler {
	var (
		mu      sync.Mutex
		service runningDashboard
		handler = http.NotFoundHandler()
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		for _, m := range gw.RunningModules() {
			if d, ok := m.(runningDashboard); ok && d != service {
				service, handler = d, d.Handler()
			}
		}
		now := handler
		mu.Unlock()
		now.ServeHTTP(w, r)
	})
}

// needed are the modules a gateway does not start without unless schild.yaml
// switches off what they do.
func needed() map[string]modules.SchildServiceFactory {
	all := caddyplugin.Modules()
	only := map[string]modules.SchildServiceFactory{}
	for _, id := range []string{"schild.agentapi", "schild.dashboard", "schild.waf", "schild.behaviour", "schild.monitoring"} {
		only[id] = all[id]
	}
	return only
}

// NeededModules is the smallest build that starts with the default settings, for a
// test of a build without another module. more are the modules the test needs besides.
func NeededModules(t testing.TB, more ...string) core.LoadedModules {
	factories := needed()
	for _, id := range more {
		factories[id] = caddyplugin.Modules()[id]
	}
	return LoadModules(t, factories)
}

// LoadModules gives a gateway of core.NewGateway its modules, and ends them with the test.
func LoadModules(t testing.TB, factories map[string]modules.SchildServiceFactory) core.LoadedModules {
	return LoadModulesWith(t, factories, nil)
}

// LoadModulesWith is LoadModules with the JSON of modules by their name
// (Options.ModuleSettings).
func LoadModulesWith(t testing.TB, factories map[string]modules.SchildServiceFactory, settings map[string]string) core.LoadedModules {
	loaded, end, err := oneConfig(t, factories, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(end)
	return loaded
}

// oneConfig are the modules for one config. end does what Caddy does with them when it
// has ended.
func oneConfig(t testing.TB, factories map[string]modules.SchildServiceFactory, settings map[string]string) (loaded core.LoadedModules, end func(), err error) {
	filled, err := module_settings.Fill(factories, settings)
	var atConfigEnd []func() error
	loaded = core.LoadedModules{Factories: factories, Settings: filled, AtConfigEnd: func(f func() error) { atConfigEnd = append(atConfigEnd, f) }}
	return loaded, func() {
		cleanUp(t, factories)
		for _, f := range atConfigEnd {
			if err := f(); err != nil {
				t.Error(err)
			}
		}
	}, err
}

// cleanUp does what Caddy does with the modules of a config that ended.
func cleanUp(t testing.TB, loaded map[string]modules.SchildServiceFactory) {
	for id, m := range loaded {
		if c, ok := m.(caddy.CleanerUpper); ok {
			if err := c.Cleanup(); err != nil {
				t.Errorf("%s: %v", id, err)
			}
		}
	}
}

// Module returns the module of the gateway that runs now and has the type M.
func Module[M any](h *Harness) M {
	h.T.Helper()
	for _, m := range h.Gateway.RunningModules() {
		if m, ok := m.(M); ok {
			return m
		}
	}
	var none M
	h.T.Fatalf("the gateway runs no %T", none)
	return none
}

func (h *Harness) setModuleSettings(o Options, geoDatabase string) {
	h.ModuleSettings = map[string]string{}
	maps.Copy(h.ModuleSettings, o.ModuleSettings)
	h.ownSettings = map[string]string{
		"geo":       fmt.Sprintf(`{"db_path": %q}`, geoDatabase),
		"allowlist": `{"entries": [{"ip": "192.0.2.10", "label": "Testlab admin", "level": "no_block", "expires": "never"}]}`,
	}
	if h.AgentAddr != "" {
		h.ownSettings["agentapi"] = fmt.Sprintf(`{"listen": %q}`, h.AgentAddr)
	}
}

// AllModuleSettings are ModuleSettings and what the harness sets itself, for
// LoadModulesWith.
func (h *Harness) AllModuleSettings() map[string]string {
	all := maps.Clone(h.ownSettings)
	maps.Copy(all, h.ModuleSettings)
	return all
}

// adapt makes the Caddy config of the schild.yaml and puts AllModuleSettings into it. Such
// a JSON goes through the adapter again, because settings can change the rest of the
// config (config_file.ReadAdapterInput).
func (h *Harness) adapt(path string, body []byte) ([]byte, []caddyconfig.Warning, error) {
	b, said, err := caddyconfig.GetAdapter("schild").Adapt(body, map[string]any{"filename": path})
	if err != nil {
		return b, said, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, said, err
	}
	loaded := cfg["apps"].(map[string]any)["schild"].(map[string]any)["modules"].(map[string]any)
	for name, settings := range h.AllModuleSettings() {
		loaded[name] = json.RawMessage(settings)
	}
	if b, err = json.Marshal(cfg); err != nil {
		return nil, said, err
	}
	return caddyconfig.GetAdapter("schild").Adapt(b, map[string]any{"filename": filepath.Join(h.Dir, "caddy.json")})
}

// startCaddy starts the gateway as `schild run` does: the config of the
// adapter, loaded by Caddy, which starts the module schild. It returns when
// all of it runs. Caddy stops when ctx ends or the process gets SIGTERM, the
// signal a drain sends.
func (h *Harness) startCaddy(ctx context.Context, path string, body []byte, log *slog.Logger, o Options) (*core.Gateway, error) {
	var gw *core.Gateway
	core.TestOptions = func(opts *core.Options) {
		// TMPDIR belongs to the whole test binary.
		opts.Log, opts.BodyTemp, opts.BotsNow = log, false, botsNow(o)
		opts.BeforeLoops = func(started *core.Gateway) {
			gw = started
			gw.Events.Validate = true
			if o.BeforeLoops != nil {
				o.BeforeLoops(gw)
			}
		}
	}
	defer func() { core.TestOptions = nil }()
	// As `schild run` does before Caddy opens its admin socket in it.
	if err := os.MkdirAll(filepath.Join(h.Dir, "data"), 0o700); err != nil {
		return nil, err
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	cfg, _, err := h.adapt(path, body)
	if err == nil {
		err = caddy.Load(cfg, true)
	}
	if err != nil {
		signal.Stop(term)
		_ = caddy.Stop()
		return nil, err
	}
	h.done = make(chan error, 1)
	go func() {
		defer signal.Stop(term)
		select {
		case <-ctx.Done():
		case <-term:
		}
		// What the module does when the process ends (event "stopping").
		gw.DrainTraffic()
		h.done <- caddy.Stop()
	}()
	return gw, nil
}

// Reload is `schild reload`: the adapter reads schild.yaml and the Caddyfile
// again, and Caddy loads the config.
func (h *Harness) Reload() (warnings []string, err error) {
	path := filepath.Join(h.Dir, "schild.yaml")
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, said, err := h.adapt(path, body)
	for _, w := range said {
		warnings = append(warnings, w.Message)
	}
	if err != nil {
		return warnings, err
	}
	return warnings, caddy.Load(cfg, true)
}

// yaml is schild.yaml: the plain proxy to the backend, or a Caddyfile.
func (h *Harness) yaml(o Options, dashAddr, metricsAddr string) string {
	t := h.T
	var b strings.Builder
	b.WriteString("config_version: 0\nnode_name: test-node\n")
	if o.Profile == "test" {
		b.WriteString("profile: test\n")
	}
	if o.Caddyfile != "" {
		h.IngressAddr = FreeAddr(t)
		_, port, _ := net.SplitHostPort(h.IngressAddr)
		text := strings.NewReplacer("{backend}", strings.TrimPrefix(h.Backend.URL, "http://"), "{port}", port).Replace(o.Caddyfile)
		cf := filepath.Join(h.Dir, "Caddyfile")
		if err := os.WriteFile(cf, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if o.SentCaddyfile != "" {
			sent := filepath.Join(h.Dir, "data", "ingress", "sent.caddyfile")
			text := strings.NewReplacer("{backend}", strings.TrimPrefix(h.Backend.URL, "http://"), "{port}", port).Replace(o.SentCaddyfile)
			if err := os.MkdirAll(filepath.Dir(sent), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sent, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintf(&b, "listen:\n  dashboard: %q\n  metrics: %q\ningress:\n  caddyfile: %q\n  storage: %q\n", dashAddr, metricsAddr, cf, filepath.Join(h.Dir, "caddy"))
	} else {
		fmt.Fprintf(&b, "listen:\n  proxy: %q\n  dashboard: %q\n  metrics: %q\nupstream:\n  url: %q\n", h.ProxyAddr, dashAddr, metricsAddr, h.Backend.URL)
	}
	fmt.Fprintf(&b, "waf:\n  eval_timeout_ms: 5000\nstorage:\n  path: %s\n%s",
		filepath.Join(h.Dir, "data"), o.Extra)
	return b.String()
}

// Stop ends the gateway (Caddy too in listener mode) and returns its error, with
// StartFails that of the start.
func (h *Harness) Stop() error {
	if h.closed {
		return h.startErr
	}
	h.closed = true
	h.Proxy.Close()
	h.Dash.Close()
	h.cancel()
	if h.done != nil {
		select {
		case err := <-h.done:
			return err
		case <-time.After(20 * time.Second):
			return errors.New("Caddy did not stop within 20 s")
		}
	}
	time.Sleep(50 * time.Millisecond)
	// Without listeners nothing calls Gateway.Stop; end what it would end, so no writer of the request ring or the
	// metrics store is still busy when the test removes its temp directory.
	for _, m := range h.Gateway.RunningModules() {
		m.Stop()
	}
	h.endModules()
	return h.Gateway.Store.Close()
}

// Close stops everything.
func (h *Harness) Close() {
	_ = h.Stop()
	h.Backend.Close()
}

// Visit sends a request through the proxy as visitor ip (via X-Forwarded-For
// from the trusted loopback proxy).
func (h *Harness) Visit(method, path, ip, ctype, body string) *http.Response {
	h.T.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, h.Proxy.URL+path, rd)
	req.Host = "shop.example"
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.T.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp
}

// Flush waits until queued events are written and the incident writer has
// stored every queued incident and folded every pending aggregation hit
// (synchronously, not by waiting for its 500 ms tick).
func (h *Harness) Flush() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.Gateway.Events.Flush(ctx)
	h.Gateway.Gate.FlushIncidents(ctx)
}

// API calls the dashboard API and returns status and raw body.
func (h *Harness) API(method, path string, body any) (int, []byte) {
	h.T.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.Dash.URL+"/api/v0"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != "GET" && h.CSRF != "" {
		req.Header.Set("X-CSRF-Token", h.CSRF)
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		h.T.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// Login sets the first password (from localhost) and keeps the session.
func (h *Harness) Login() {
	h.T.Helper()
	code, b := h.API("POST", "/auth/setup", map[string]string{"password": h.Password, "setup_code": h.SetupCode})
	if code != 200 {
		code, b = h.API("POST", "/auth/login", map[string]string{"password": h.Password})
	}
	if code != 200 {
		h.T.Fatalf("login: %d %s", code, b)
	}
	var s struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(b, &s)
	h.CSRF = s.CSRF
}

// WaitFor polls f. The wait is long: a test that passes ends as soon as f
// holds, and under the race detector on a busy CI machine a group of
// three nodes took more than the 15 s this used to be.
func (h *Harness) WaitFor(what string, f func() bool) {
	h.T.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.T.Fatalf("timeout waiting for %s", what)
}

// botsNow is the bot engine clock of a harness: Options.BotsNow, else one
// day after the shipped range snapshot.
func botsNow(o Options) func() time.Time {
	if o.BotsNow != nil {
		return o.BotsNow
	}
	t := shippedRangesAt().Add(24 * time.Hour)
	return func() time.Time { return t }
}

// shippedRangesAt is when the oldest range snapshot of the shipped
// catalogue was fetched.
func shippedRangesAt() time.Time {
	var t time.Time
	for _, r := range bots.SharedBotDetector().Ranges() {
		at, err := time.Parse(time.RFC3339, r.FetchedAt)
		if err == nil && (t.IsZero() || at.Before(t)) {
			t = at
		}
	}
	if t.IsZero() {
		return time.Now()
	}
	return t
}

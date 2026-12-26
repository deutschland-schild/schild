//go:build !release

// Package apptest assembles a complete schild (core.NewGateway) with a test backend
// for integration and API contract tests. TEST ONLY.
//
// # Which test may run in parallel
//
// The tests that run whole gateways (core/test and feature/<name>/test)
// wait for real time most of the time, so they run in parallel where nothing of the
// process is theirs alone. A test function calls Parallel(t) of this package as its
// first statement (never t.Parallel itself, see there for the reason) unless one of
// these holds, for the test itself or for a helper it calls:
//
//   - It starts the embedded Caddy (Options.Listeners) or reads a Caddyfile
//     (Options.Caddyfile). A process has one Caddy, and the check of a
//     Caddyfile binds a gate for a moment. New refuses both in a parallel
//     test.
//   - It changes something of the package: a hook or a time of a module
//     (the functions Set... of this package, group_of_gateways.OneGroupHashKey).
//     These are for every gateway of the process.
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
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin/standard" // the modules and the adapter
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/bots/botstest"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/geo/geotest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/module_settings"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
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
	// Settings are those of the gateway itself, for the next Reload.
	Settings gateway_settings.GatewaySettings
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
	// Rules are the settings of the module waf as YAML lines (two spaces deep), e.g.
	// "  crs: {state: detect}\n". The harness adds local.dir <dir>/rules.d
	// and crowdsec.auto_update false unless they name local or crowdsec;
	// {rules.d} stands for <dir>/rules.d.
	Rules string
	// ModuleSettings is the JSON of modules by their name (apps.schild.modules), e.g.
	// "export". A test with Listeners may change Harness.ModuleSettings before a Reload.
	// The harness adds what a test cannot run without (AllModuleSettings).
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
	// Caddyfile are the websites (ADR-0014): the text is written to
	// <dir>/Caddyfile with {backend} replaced by the backend's host:port and
	// {port} by a free port (Harness.IngressAddr). The harness adds the settings of
	// schild to the global options. Without it there is one website for every host, as
	// `schild proxy` has it.
	Caddyfile string
	// TrustedProxies are the proxies in front, nil for this machine (not with Listeners).
	TrustedProxies []string
	// CoreOnly runs the gateway as a small build with the modules of NeededModules only
	// (not with Listeners).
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

// refuseMultipathTCP ends a test that would listen in another way than schild. Its gateway
// loses requests in a reload, and only on a kernel with Multipath TCP.
func refuseMultipathTCP(t testing.TB) {
	t.Helper()
	if listen := (net.ListenConfig{}); listen.MultipathTCP() {
		t.Fatal("this test listens with Multipath TCP, schild does not: go.work turns it off with godebug multipathtcp=0")
	}
}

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
		refuseMultipathTCP(t)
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
	if err := geotest.WriteGeoFixture(geoDatabase); err != nil {
		t.Fatal(err)
	}
	h.setModuleSettings(o, geoDatabase)
	h.Settings = gateway_settings.GatewaySettings{Profile: o.Profile, NodeName: "test-node", DataDir: filepath.Join(h.Dir, "data")}
	h.Settings.SetDefaults()
	path := h.writeFirstCaddyfile(o)
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if os.Getenv("SCHILD_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	var gw *core.Gateway
	var err error
	loaded := caddymodule.Modules()
	if o.Listeners {
		gw, err = h.startCaddy(ctx, path, log, o)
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
		leaveOut(t, loaded, o.Without)
		var forConfig core.LoadedModules
		opts := h.CoreOptions(core.LoadedModules{})
		opts.Log, opts.BotsNow = log, botsNow(o)
		if o.TrustedProxies != nil {
			opts.ProxiesInFront.Trusted = o.TrustedProxies
		}
		if o.Caddyfile != "" {
			opts.Caddyfile, err = CheckedCaddyfile(path)
		}
		if forConfig, h.endModules, err = oneConfigUnless(err, t, loaded, h.AllModuleSettings()); err == nil {
			opts.Modules = forConfig
			gw, err = core.NewGateway(ctx, opts)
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
	h.Gateway = gw
	h.SetupCode = h.CurrentSetupCode()
	if !o.Listeners {
		checkEvents(gw)
		if o.BeforeLoops != nil {
			o.BeforeLoops(gw)
		}
		gw.Loops(ctx)
		gw.FirstConfigRuns(ctx) // as Caddy says once every app has started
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
	h.Proxy = httptest.NewServer(GateOf(gw).Handler(forward))
	h.Dash = httptest.NewServer(h.dashboard(gw))
	jar, _ := cookiejar.New(nil)
	h.Client = &http.Client{Jar: jar}
	t.Cleanup(h.Close)
	return h
}

// CoreOptions are the options of a gateway without Caddy that has the settings of h.
func (h *Harness) CoreOptions(loaded core.LoadedModules) core.Options {
	return core.Options{Settings: h.Settings, Modules: loaded, NoListeners: true,
		Load:           func([]byte) error { return errors.New("this gateway runs without Caddy") },
		ProxiesInFront: modules.ProxiesInFront{Trusted: []string{"127.0.0.1/32", "::1/128"}}}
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

// needed are the modules that most tests of a small build use.
func needed() map[string]modules.SchildServiceFactory {
	all := caddymodule.Modules()
	only := map[string]modules.SchildServiceFactory{}
	for _, id := range []string{"schild.hot_path", "schild.audit_log", "schild.agentapi", "schild.dashboard", "schild.waf", "schild.behaviour", "schild.events", "schild.metrics", "schild.monitoring", "schild.released_clients", "schild.storage"} {
		only[id] = all[id]
	}
	return only
}

// NeededModules is a small build, for a test of a build without another module. more are the modules the test needs besides.
func NeededModules(t testing.TB, more ...string) core.LoadedModules {
	factories := needed()
	for _, id := range more {
		factories[id] = caddymodule.Modules()[id]
	}
	return LoadModules(t, factories)
}

// BehaviourSettings are the settings the module schild.behaviour applies.
func (h *Harness) BehaviourSettings() behaviour.SettingsInForce {
	h.T.Helper()
	return h.Module[behaviour.Rules]().Settings()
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
	settings = withoutHub(settings)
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

// oneConfigUnless is oneConfig, but with err there is no config.
func oneConfigUnless(err error, t testing.TB, factories map[string]modules.SchildServiceFactory, settings map[string]string) (core.LoadedModules, func(), error) {
	if err != nil {
		return core.LoadedModules{}, func() {}, err
	}
	return oneConfig(t, factories, settings)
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

// startCaddy starts the gateway as `schild run` does: the config of the
// adapter, loaded by Caddy, which starts the module schild. It returns when
// all of it runs. Caddy stops when ctx ends or the process gets SIGTERM, the
// signal a drain sends.
func (h *Harness) startCaddy(ctx context.Context, path string, log *slog.Logger, o Options) (*core.Gateway, error) {
	var gw *core.Gateway
	core.TestOptions = func(opts *core.Options) {
		// TMPDIR belongs to the whole test binary.
		opts.Log, opts.BodyTemp, opts.BotsNow = log, false, botsNow(o)
		opts.BeforeLoops = func(started *core.Gateway) {
			gw = started
			checkEvents(gw)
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
	cfg, _, err := adapted(path)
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
	running := h.Gateway.RunningModules()
	for slot := range modules.StopSlots() {
		for _, m := range running {
			if m.StopSlot() == slot {
				m.Stop()
			}
		}
	}
	h.endModules() // the storage closes schild.db
	return nil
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
	flushEvents(ctx, h.Gateway)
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
	for _, r := range botstest.SharedBotDetector().Ranges() {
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

// leaveOut takes a module out of the build. A wrong id would test the whole build.
func leaveOut(t testing.TB, loaded map[string]modules.SchildServiceFactory, id string) {
	t.Helper()
	if _, known := loaded[id]; id != "" && !known {
		t.Fatalf("Without: this build has no module %q", id)
	}
	delete(loaded, id)
}

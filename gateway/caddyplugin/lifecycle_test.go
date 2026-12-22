package caddyplugin

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/gate"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/geo"
	"github.com/deutschland-schild/schild/gateway/internal/platform/testport"
)

// testSite is one schild.yaml for tests plus its directories.
type testSite struct {
	dir     string
	cfgPath string
	dash    string
	metrics string
}

func (s *testSite) dataDir() string { return filepath.Join(s.dir, "data") }

// writeSite writes a minimal valid schild.yaml with free listeners for the
// dashboard, metrics and agent API. extra is appended YAML.
func writeSite(t *testing.T, extra string) *testSite {
	t.Helper()
	dir := t.TempDir()
	if err := geo.WriteFixture(filepath.Join(dir, "geo", "geo.mmdb")); err != nil {
		t.Fatal(err)
	}
	s := &testSite{dir: dir, cfgPath: filepath.Join(dir, "schild.yaml"), dash: testport.Free(t), metrics: testport.Free(t)}
	yaml := fmt.Sprintf(`config_version: 0
node_name: plugin-test
listen:
  proxy: %q
  dashboard: %q
  metrics: %q
upstream:
  url: "http://127.0.0.1:9"
waf:
  eval_timeout_ms: 5000
geo:
  db_path: %s
storage:
  path: %s
agent_api: {listen: %q}
rules:
  crowdsec: {auto_update: false}
  local: {dir: %q}
%s`, testport.Free(t), s.dash, s.metrics,
		filepath.Join(dir, "geo", "geo.mmdb"), filepath.Join(dir, "data"), testport.Free(t), filepath.Join(dir, "rules.d"), extra)
	if err := os.WriteFile(s.cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// siteConfig is a Caddy config with the schild.yaml at path. apps are more
// apps of the config.
func siteConfig(t *testing.T, path string, apps map[string]any) []byte {
	t.Helper()
	all := map[string]any{"schild": map[string]any{"config_file": path}}
	maps.Copy(all, apps)
	cfg, err := json.Marshal(map[string]any{
		"admin": map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
		"apps":  all,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// failingApps is an HTTP app that does not start: its address is taken.
func failingApps(t *testing.T) map[string]any {
	t.Helper()
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	return map[string]any{"http": map[string]any{"servers": map[string]any{"x": map[string]any{"listen": []string{busy.Addr().String()}}}}}
}

// provisionSite provisions a config with the schild.yaml at path and starts
// nothing, as `caddy validate` does. After an error Caddy has cleaned it up.
func provisionSite(t *testing.T, path string) (*App, error) {
	t.Helper()
	var cfg caddy.Config
	if err := json.Unmarshal(siteConfig(t, path, nil), &cfg); err != nil {
		t.Fatal(err)
	}
	ctx, err := caddy.ProvisionContext(&cfg)
	if err != nil {
		return nil, err
	}
	a, err := ctx.App("schild")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.(*App).Cleanup() }) // a second Cleanup does nothing
	return a.(*App), nil
}

// loadSite provisions and starts such a config beside the ones that run.
func loadSite(t *testing.T, path string) *App {
	t.Helper()
	a, err := provisionSite(t, path)
	if err == nil {
		err = a.Start()
	}
	if err == nil {
		err = loaded{a}.Handle(t.Context(), caddy.Event{})
	}
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// gateOf is the gate the handlers of a loaded config get.
func gateOf(t *testing.T, a *App) *gate.Gate {
	t.Helper()
	source, err := a.Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	g, err := source(t.Context())
	if err != nil || g == nil {
		t.Fatalf("gate: %v, %v", g, err)
	}
	return g
}

// sessionOf is the running gateway behind a loaded config.
func sessionOf(a *App) *app.App { return a.st.app }

// TestUsagePoolSharesAndReleases: two configs with one schild.yaml share one
// Schild instance (one gate, one SQLite handle, refcount 2); Cleanup of one
// keeps it running; Cleanup of the last stops it (caddy.UsagePool Destruct ->
// App.Stop).
func TestUsagePoolSharesAndReleases(t *testing.T) {
	site := writeSite(t, "")
	before := runtime.NumGoroutine()

	u1 := loadSite(t, site.cfgPath)
	g1 := gateOf(t, u1)
	key := site.dataDir()
	if n, ok := states.References(key); !ok || n != 1 {
		t.Fatalf("pool references after the first load: %d %v", n, ok)
	}
	u2 := loadSite(t, site.cfgPath)
	if g1 != gateOf(t, u2) {
		t.Fatal("a second load of the same schild.yaml made a second gate")
	}
	if n, _ := states.References(key); n != 2 {
		t.Fatalf("pool references after the second load: %d", n)
	}
	if sessionOf(u1) != sessionOf(u2) {
		t.Fatal("a second load of the same schild.yaml made a second session")
	}
	sess := sessionOf(u1)
	if !sess.Running() {
		t.Fatal("session not running")
	}
	if w := dashboardStatus(t, site.dash); w != http.StatusOK {
		t.Fatalf("dashboard before release: %d", w)
	}
	inFlight, err := u1.Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	// One Cleanup: still running.
	if err := u1.Cleanup(); err != nil {
		t.Fatal(err)
	}
	// A second Cleanup of the same config must not take the other's hold.
	if err := u1.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if n, _ := states.References(key); n != 1 {
		t.Fatalf("pool references after the first Cleanup: %d", n)
	}
	if !sess.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("session stopped before its last Cleanup")
	}
	// Last Cleanup: Destruct stops it.
	if err := u2.Cleanup(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sess.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("session did not stop after the last Cleanup")
	}
	if _, ok := states.References(key); ok {
		t.Fatal("pool entry still present after the last Cleanup")
	}
	if dashboardStatus(t, site.dash) != 0 {
		t.Fatal("dashboard listener still open after release")
	}
	// A request still in a handler of a cleaned up config reaches the gate.
	if g, err := inFlight(t.Context()); g != g1 || err != nil {
		t.Fatalf("gate after Cleanup: %p, %v, want %p", g, err, g1)
	}
	waitGoroutines(t, before, 60*time.Second)
}

// TestChangedConfigKeepsTheState: a reload after the schild.yaml changed
// takes the settings over into the running instance of the data directory:
// same gate, same session. The Cleanup of the old config leaves the new
// settings in force, and a stop ends the instance.
func TestChangedConfigKeepsTheState(t *testing.T) {
	site := writeSite(t, "")
	if err := caddy.Load(siteConfig(t, site.cfgPath, nil), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	s1 := sessionOfPool(t, site.dataDir())
	g1 := s1.Gate
	if !s1.Config().WaitingPage.On() {
		t.Fatal("waiting page off before the change")
	}
	appendTo(t, site.cfgPath, "waiting_page: {enabled: false}\n")
	if err := caddy.Load(siteConfig(t, site.cfgPath, nil), true); err != nil {
		t.Fatal(err)
	}
	// Load has ended the old config.
	if s2 := sessionOfPool(t, site.dataDir()); s2 != s1 || s2.Gate != g1 {
		t.Fatal("a changed schild.yaml replaced the running instance")
	}
	if n, _ := states.References(site.dataDir()); n != 1 {
		t.Fatalf("pool references after the reload: %d", n)
	}
	if !s1.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("the cleanup of the old config stopped the instance")
	}
	if s1.Config().WaitingPage.On() {
		t.Fatal("the changed setting is not in force after the reload")
	}
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s1.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("the instance did not stop with the last config")
	}
	waitNoSchildGoroutines(t, 60*time.Second)
}

// TestFailedLoadLeavesTheSettings: another app of the new config does not
// start, so Caddy keeps the old config. The settings of the new one never
// come into force. Caddy starts the apps in random order, so this runs until
// schild has been started before the app that fails.
func TestFailedLoadLeavesTheSettings(t *testing.T) {
	site := writeSite(t, "")
	if err := caddy.Load(siteConfig(t, site.cfgPath, nil), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	s1 := sessionOfPool(t, site.dataDir())
	appendTo(t, site.cfgPath, "waiting_page: {enabled: false}\n")
	bad := siteConfig(t, site.cfgPath, failingApps(t))
	for range 10 {
		if err := caddy.Load(bad, true); err == nil {
			t.Fatal("a config with a busy address started")
		}
		if !s1.Config().WaitingPage.On() {
			t.Fatal("the failed load changed a setting")
		}
		if !s1.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
			t.Fatal("the failed load stopped the instance")
		}
		if n, _ := states.References(site.dataDir()); n != 1 {
			t.Fatalf("pool references after the failed load: %d", n)
		}
	}
}

// TestProvisionOpensNothing: `caddy validate` provisions a config and never
// starts it. That opens no store and no listener.
func TestProvisionOpensNothing(t *testing.T) {
	site := writeSite(t, "")
	a, err := provisionSite(t, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(site.dataDir()); !os.IsNotExist(err) {
		t.Fatalf("Provision made the data directory: %v", err)
	}
	if dashboardStatus(t, site.dash) != 0 {
		t.Fatal("Provision opened the dashboard")
	}
	if err := a.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, ok := states.References(site.dataDir()); ok {
		t.Fatal("pool entry left after Cleanup")
	}
}

// TestRequestWaitsForTheStart: Caddy may open the site listeners before
// schild starts. A request then waits for the gate, and gets an error when
// the start fails.
func TestRequestWaitsForTheStart(t *testing.T) {
	for _, fail := range []bool{false, true} {
		site := writeSite(t, "")
		a, err := provisionSite(t, site.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		source, err := a.Acquire("")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan error, 1)
		go func() {
			_, err := source(t.Context())
			got <- err
		}()
		select {
		case err := <-got:
			t.Fatalf("the request did not wait: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		if fail {
			busy, err := net.Listen("tcp", site.dash)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = busy.Close() }()
		}
		if err := a.Start(); (err != nil) != fail {
			t.Fatalf("start: %v, want failure %v", err, fail)
		}
		select {
		case err := <-got:
			if (err != nil) != fail {
				t.Fatalf("gate: %v, want failure %v", err, fail)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the request still waits after the start")
		}
		if err := a.Cleanup(); err != nil {
			t.Fatal(err)
		}
		if _, ok := states.References(site.dataDir()); ok {
			t.Fatal("pool entry left after Cleanup")
		}
	}
}

// TestSecondFileRefused: the site blocks of one config name one schild.yaml.
// The default file counts as a name too.
func TestSecondFileRefused(t *testing.T) {
	site := writeSite(t, "")
	b, err := os.ReadFile(site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(site.dir, "other.yaml")
	if err := os.WriteFile(other, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCHILD_CONFIG", other)
	a, err := provisionSite(t, "") // the directives name the file
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Acquire(site.cfgPath); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Acquire(site.cfgPath); err != nil {
		t.Fatalf("the same file again: %v", err)
	}
	for _, second := range []string{other, ""} {
		if _, err := a.Acquire(second); err == nil || !strings.Contains(err.Error(), "one schild.yaml") {
			t.Fatalf("second file %q: %v", second, err)
		}
	}
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestBindModeUnaffected: with a gate bound (caddymod.Bind, the standalone
// `schild` binary), http.handlers.schild uses the bound gate and never asks
// this package (no Acquire, no pool change).
func TestBindModeUnaffected(t *testing.T) {
	site := writeSite(t, "")
	u := loadSite(t, site.cfgPath)
	g := gateOf(t, u)
	key := site.dataDir()
	release, err := caddymod.Bind(g)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	refsBefore, _ := states.References(key)

	var calls atomic.Int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
		return nil
	})
	h := &caddymod.Handler{Config: site.cfgPath}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://a.example.test/hello", nil)
	if err := h.ServeHTTP(rec, req, next); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("bound gate did not serve: %d, next %d", rec.Code, calls.Load())
	}
	if got := caddymod.Bound(); got != g {
		t.Fatal("bound gate changed")
	}
	if refsAfter, _ := states.References(key); refsAfter != refsBefore {
		t.Fatalf("Bind mode touched the plugin pool: refs %d -> %d", refsBefore, refsAfter)
	}
	if err := u.Cleanup(); err != nil {
		t.Fatal(err)
	}
}

// dashboardStatus returns the HTTP status of the dashboard health endpoint,
// or 0 when the listener is closed.
func dashboardStatus(t *testing.T, addr string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return 0
	}
	_ = c.Close()
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// waitNoSchildGoroutines waits until no goroutine of the schild gateway
// (internal/...) is left. The test's own HTTP fixtures (the backend server
// and the client's keep-alive connections) are not schild's and stay.
func waitNoSchildGoroutines(t *testing.T, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		buf := make([]byte, 4<<20)
		k := runtime.Stack(buf, true)
		if n := schildGoroutines(buf[:k]); n == 0 {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("%d schild goroutines left after cleanup:\n%s", n, buf[:k])
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// schildGoroutines counts goroutines whose stack belongs to the schild
// gateway packages under internal/.
func schildGoroutines(stack []byte) int {
	n := 0
	for _, g := range strings.Split(string(stack), "\n\n") {
		if strings.Contains(g, "schild/gateway/internal/") && !strings.Contains(g, "caddyplugin") {
			n++
		}
	}
	return n
}

// waitGoroutines waits until the goroutine count returned to at most base.
func waitGoroutines(t *testing.T, base int, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		runtime.GC()
		n := runtime.NumGoroutine()
		if n <= base {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			k := runtime.Stack(buf, true)
			t.Fatalf("goroutines %d > %d after cleanup:\n%s", n, base, buf[:k])
		}
		time.Sleep(50 * time.Millisecond)
	}
}

package caddyplugin

import (
	"fmt"
	"io"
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

// TestUsagePoolSharesAndReleases: two Acquires of one schild.yaml share one
// Schild instance (one gate, one SQLite handle, refcount 2); Release of one
// keeps it running; Release of the last stops it (caddy.UsagePool Destruct ->
// Session.Cleanup).
func TestUsagePoolSharesAndReleases(t *testing.T) {
	site := writeSite(t, "")
	before := runtime.NumGoroutine()

	u1, err := shared.acquire(caddy.Context{}, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	g1, err := u1.Gate()
	if err != nil || g1 == nil {
		t.Fatalf("first gate: %v", err)
	}
	if err := u1.Validate(); err != nil {
		t.Fatalf("first validate: %v", err)
	}
	key, _, err := instanceKey(site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := shared.pool.References(key); !ok || n != 1 {
		t.Fatalf("pool references after first Acquire: %d %v", n, ok)
	}
	u2, err := shared.acquire(caddy.Context{}, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	g2, _ := u2.Gate()
	if g1 != g2 {
		t.Fatal("a second Acquire of the same schild.yaml made a second gate")
	}
	if n, _ := shared.pool.References(key); n != 2 {
		t.Fatalf("pool references after second Acquire: %d", n)
	}
	if u1.(*gateUse).session != u2.(*gateUse).session {
		t.Fatal("a second Acquire of the same schild.yaml made a second session")
	}
	sess := u1.(*gateUse).session
	if !sess.Running() {
		t.Fatal("session not running")
	}
	if w := dashboardStatus(t, site.dash); w != http.StatusOK {
		t.Fatalf("dashboard before release: %d", w)
	}
	// One Release: still running.
	if err := u1.Release(); err != nil {
		t.Fatal(err)
	}
	if n, _ := shared.pool.References(key); n != 1 {
		t.Fatalf("pool references after first Release: %d", n)
	}
	if !sess.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("session stopped before its last Release")
	}
	// Last Release: Destruct (Session.Cleanup) stops it.
	if err := u2.Release(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sess.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("session did not stop after the last Release")
	}
	if _, ok := shared.pool.References(key); ok {
		t.Fatal("pool entry still present after the last Release")
	}
	if dashboardStatus(t, site.dash) != 0 {
		t.Fatal("dashboard listener still open after release")
	}
	if n := len(shared.current); n != 0 {
		t.Fatalf("current index not empty: %d", n)
	}
	waitGoroutines(t, before, 60*time.Second)
}

// TestUsagePoolReplaceOnChangedConfig: an Acquire of another schild.yaml (or
// of the same path after the file changed) replaces the running instance of
// the data directory: the old one stops before the new one starts (its
// listeners are free again), and both pool entries are released cleanly.
func TestUsagePoolReplaceOnChangedConfig(t *testing.T) {
	site := writeSite(t, "")
	before := runtime.NumGoroutine()
	u1, err := shared.acquire(caddy.Context{}, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s1 := u1.(*gateUse).session
	g1, _ := u1.Gate()

	// Change schild.yaml content: another digest is another instance.
	f, err := os.OpenFile(site.cfgPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("\n# changed\n")
	_ = f.Close()

	u2, err := shared.acquire(caddy.Context{}, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s2 := u2.(*gateUse).session
	if s1 == s2 {
		t.Fatal("changed schild.yaml shared the old instance")
	}
	select {
	case <-s1.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("old instance not stopped by the replace")
	}
	g2, _ := u2.Gate()
	if g1 == g2 {
		t.Fatal("replaced instance kept the old gate")
	}
	if !s2.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("new instance not serving")
	}
	// The old handler's Release (old config cleanup) must not destroy the
	// new instance's pool entry.
	if err := u1.Release(); err != nil {
		t.Fatal(err)
	}
	if !s2.Running() {
		t.Fatal("releasing the old hold stopped the new instance")
	}
	if err := u2.Release(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s2.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("new instance did not stop after the last Release")
	}
	waitGoroutines(t, before, 60*time.Second)
}

// TestBindModeUnaffected: with a gate bound (caddymod.Bind, the standalone
// `schild` binary), http.handlers.schild uses the bound gate and never asks
// this package (no Acquire, no pool change).
func TestBindModeUnaffected(t *testing.T) {
	site := writeSite(t, "")
	u, err := shared.acquire(caddy.Context{}, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := u.Gate()
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := instanceKey(site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	release, err := caddymod.Bind(g)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	refsBefore, _ := shared.pool.References(key)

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
	if err := h.Validate(); err != nil {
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
	if err := h.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if got := caddymod.Bound(); got != g {
		t.Fatal("handler Cleanup released the bound gate")
	}
	if refsAfter, _ := shared.pool.References(key); refsAfter != refsBefore {
		t.Fatalf("Bind mode touched the plugin pool: refs %d -> %d", refsBefore, refsAfter)
	}
	if err := u.Release(); err != nil {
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

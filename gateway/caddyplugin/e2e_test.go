package caddyplugin

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/config_text"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// e2eBackend is a test application behind the schild handler.
func e2eBackend(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "app ok")
	}))
	t.Cleanup(b.Close)
	return b, &hits
}

// adaptedCaddyfile adapts text exactly as Caddy does (stock adapter, the
// `schild` directive of caddymodule) and quiets the default log so the test
// output stays readable.
func adaptedCaddyfile(t *testing.T, text string) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "Caddyfile")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _, err := caddy_config.ReadCaddyfile(p)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	logging, _ := m["logging"].(map[string]any)
	if logging == nil {
		logging = map[string]any{}
		m["logging"] = logging
	}
	logs, _ := logging["logs"].(map[string]any)
	if logs == nil {
		logs = map[string]any{}
		logging["logs"] = logs
	}
	logs["default"] = map[string]any{"level": "ERROR"}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// caddyfileWithSchild is a Caddyfile whose one site uses schild in front of a
// reverse_proxy, with the settings in dir.
func caddyfileWithSchild(t *testing.T, port, backendURL, dir, dataDir string) string {
	t.Helper()
	return withOptions(t, fmt.Sprintf(`{
	auto_https off
	admin off
}
http://a.example.test:%s {
	schild
	reverse_proxy %s
}
`, port, strings.TrimPrefix(backendURL, "http://")), dir, dataDir)
}

// withOptions adds the global option schild to a Caddyfile, with the settings in dir, and has
// Caddy take the client from the header the tests send.
func withOptions(t *testing.T, caddyfile, dir, dataDir string) string {
	t.Helper()
	return withSettings(t, caddyfile, dataDir, settingsOf(t, dir))
}

func withSettings(t *testing.T, caddyfile, dataDir string, modules map[string]string) string {
	t.Helper()
	option, err := config_text.SchildOption(fmt.Sprintf(`{"node_name": "plugin-test", "data_dir": %q}`, dataDir), modules)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(config_text.WithoutGlobalOptions(caddyfile), "\tservers {") {
		option = config_text.ProxiesOnThisMachine + option
	}
	return config_text.WithGlobalOptions(caddyfile, option)
}

// waitTCP waits until a listener accepts connections on addr.
func waitTCP(t *testing.T, addr string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s not listening after %s: %v", addr, d, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// do sends a request through the Caddy listener as host, with the visitor
// address in X-Forwarded-For (the loopback peer is in trusted_proxies).
func do(t *testing.T, addr, path, xff string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
	req.Host = "a.example.test:" + strings.TrimPrefix(addr, "127.0.0.1:")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	var resp *http.Response
	var err error
	for range 100 {
		if resp, err = http.DefaultClient.Do(req); err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestCaddyLoadServeReloadStop is the plugin lifecycle in a real Caddy of
// this process: caddy.Load with the adapted Caddyfile provisions the schild
// handler, which acquires the Schild instance from the UsagePool; requests
// are inspected by the gate (clean passes, an XSS attack is blocked); a
// `caddy reload` (Load again) shares the same instance; a reload without
// the schild directive releases it and stops it (no goroutine, listener or
// SQLite handle left behind).
func TestCaddyLoadServeReloadStop(t *testing.T) {
	backend, hits := e2eBackend(t)
	site := writeSite(t)
	port := testport.Free(t)
	_, p, _ := net.SplitHostPort(port)
	addr := "127.0.0.1:" + p
	cfg := adaptedCaddyfile(t, caddyfileWithSchild(t, p, backend.URL, site.dir, site.dataDir()))
	key := site.dataDir()
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatalf("caddy.Load: %v", err)
	}
	defer func() { _ = caddy.Stop() }()
	waitTCP(t, addr, 30*time.Second)

	// Clean request: passes the gate to the backend.
	if code, body := do(t, addr, "/hello", "198.51.100.23"); code != 200 || body != "app ok" {
		t.Fatalf("clean: %d %q", code, body)
	}
	// Attack: the CRS blocks it (autoblock), the backend is not reached.
	if code, _ := do(t, addr, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "203.0.113.5"); code != 403 {
		t.Fatalf("xss: %d", code)
	}
	if hits.Load() != 1 {
		t.Fatalf("backend hits %d, want 1", hits.Load())
	}
	s0 := sessionOfPool(t, key)
	if s0 == nil {
		t.Fatal("no session in the pool after the load")
	}
	if n, _ := states.References(key); n != 1 {
		t.Fatalf("pool references after the load: %d", n)
	}

	// `caddy reload` of the same Caddyfile: the Schild instance is shared.
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatalf("reload: %v", err)
	}
	waitTCP(t, addr, 30*time.Second)
	if got := sessionOfPool(t, key); got != s0 {
		t.Fatal("a reload made a second Schild session")
	}
	if n, _ := states.References(key); n != 1 {
		t.Fatalf("pool references after the reload: %d", n)
	}
	if code, body := do(t, addr, "/hello", "198.51.100.23"); code != 200 || body != "app ok" {
		t.Fatalf("after reload: %d %q", code, body)
	}
	if code, _ := do(t, addr, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "203.0.113.6"); code != 403 {
		t.Fatalf("xss after reload: %d", code)
	}
	if stopped(s0) {
		t.Fatal("session not running after the reload")
	}

	// Reload to a config without the schild directive: the last reference is
	// released and the instance stops.
	noSchild := adaptedCaddyfile(t, fmt.Sprintf("{\n\tauto_https off\n\tadmin off\n}\nhttp://a.example.test:%s {\n\treverse_proxy %s\n}\n", p, strings.TrimPrefix(backend.URL, "http://")))
	if err := caddy.Load(noSchild, true); err != nil {
		t.Fatalf("reload without schild: %v", err)
	}
	select {
	case <-s0.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("session did not stop when the schild directive left the config")
	}
	if _, ok := states.References(key); ok {
		t.Fatal("pool entry left after the schild directive left the config")
	}
	if dashboardStatus(t, site.dash) != 0 {
		t.Fatal("dashboard listener still open after the schild directive left the config")
	}
	if err := caddy.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	waitNoSchildGoroutines(t, 60*time.Second)
}

func stopped(gw *core.Gateway) bool {
	select {
	case <-gw.Stopped():
		return true
	default:
		return false
	}
}

// sessionOfPool returns the gateway the pool holds under key, or nil.
func sessionOfPool(t *testing.T, key string) *core.Gateway {
	t.Helper()
	var s *core.Gateway
	states.Range(func(k, v any) bool {
		if k == key {
			s = v.(*state).app
			return false
		}
		return true
	})
	return s
}

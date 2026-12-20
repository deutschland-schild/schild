package caddyplugin

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/geo"
	"github.com/deutschland-schild/schild/gateway/internal/platform/testport"
)

// writeSiteAt writes a minimal valid schild.yaml at dir/schild.yaml with the
// given dashboard and metrics addresses, a data dir under dir and a geo
// fixture. extra is appended YAML.
func writeSiteAt(t *testing.T, dir, dash, metrics, extra string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "geo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := geo.WriteFixture(filepath.Join(dir, "geo", "geo.mmdb")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "schild.yaml")
	yaml := `config_version: 0
node_name: plugin-test
listen:
  proxy: "` + testport.Free(t) + `"
  dashboard: "` + dash + `"
  metrics: "` + metrics + `"
upstream:
  url: "http://127.0.0.1:9"
waf:
  eval_timeout_ms: 5000
geo:
  db_path: ` + filepath.Join(dir, "geo", "geo.mmdb") + `
storage:
  path: ` + filepath.Join(dir, "data") + `
agent_api: {listen: "` + testport.Free(t) + `"}
rules:
  crowdsec: {auto_update: false}
  local: {dir: "` + filepath.Join(dir, "rules.d") + `"}
` + extra
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestFailedReloadKeepsPreviousSession: a reload that fails (invalid YAML, or
// a config that cannot start because a listener is busy) must not leave the
// previous live session stopped behind the old Caddy config (the "zombie
// gate"). The previous session stays running and serving, and a failed
// acquire leaves no pool reference behind.
func TestFailedReloadKeepsPreviousSession(t *testing.T) {
	site := writeSite(t, "")
	u1, err := shared.acquire(caddy.Context{}, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	u1Released := false
	defer func() {
		if !u1Released {
			_ = u1.Release()
		}
	}()
	s1 := u1.(*gateUse).session
	key1, _, err := instanceKey(site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !s1.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("first session not serving")
	}

	// (1) Reload to YAML that config.ParseSite rejects.
	badPath := filepath.Join(site.dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("listen: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := shared.acquire(caddy.Context{}, badPath); err == nil {
		t.Fatal("acquire of an invalid config succeeded")
	}
	if !s1.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("failed reload (invalid YAML) degraded the previous session")
	}

	// (2) Reload to a different schild.yaml for the same data directory whose
	// dashboard listener is already taken: the swap stops the old session to
	// free its ports, the new start fails, and the old session is restored.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	busyAddr := busy.Addr().String()
	// Same data dir and same metrics port as the running session; dashboard
	// points at the busy port, so the bind fails partway through the start.
	busyDir := filepath.Join(site.dir, "busy")
	badListen := writeSiteAt(t, busyDir, busyAddr, site.metrics, "")
	// Same data dir as the running session (storage.path = site.dir/data).
	raw, err := os.ReadFile(badListen)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), filepath.Join(busyDir, "data"), filepath.Join(site.dir, "data"), 1))
	if err := os.WriteFile(badListen, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := shared.acquire(caddy.Context{}, badListen); err == nil {
		t.Fatal("acquire with busy dashboard listener succeeded")
	}
	// The old session was stopped for the swap and the previous config's
	// bytes restored as a new session: the data dir must be served again.
	cur, ok := shared.current[key1.DataDir]
	if !ok || !cur.session.Running() {
		t.Fatal("failed reload left the data directory with no running session (zombie gate)")
	}
	// The restored session has the same pool identity as the old hold: a
	// handler of the old config (u1) still reaches it.
	if g, err := u1.Gate(); err != nil || g == nil {
		t.Fatalf("old hold lost its gate after failed reload: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for dashboardStatus(t, site.dash) != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("previous dashboard listener not serving after failed reload")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := shared.pool.References(key1); !ok {
		t.Fatal("previous pool entry lost after failed reload")
	}
	if err := u1.Release(); err != nil {
		t.Fatal(err)
	}
	u1Released = true
	select {
	case <-cur.session.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("restored session did not stop after the last release")
	}
}

// TestFailedValidateReleasesPoolHold: an invalid schild.yaml never takes a
// pool hold, and a hold released after a failed Validate (gate not ready)
// returns the reference count to zero and stops the session.
func TestFailedValidateReleasesPoolHold(t *testing.T) {
	site := writeSite(t, "")
	if _, err := shared.acquire(caddy.Context{}, filepath.Join(site.dir, "missing.yaml")); err == nil {
		t.Fatal("acquire of a missing config succeeded")
	}
	if len(shared.current) != 0 {
		t.Fatalf("current index changed after failed acquire: %d", len(shared.current))
	}

	u, err := shared.acquire(caddy.Context{}, site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	uReleased := false
	defer func() {
		if !uReleased {
			_ = u.Release()
		}
	}()
	key, _, err := instanceKey(site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := shared.pool.References(key); !ok || n != 1 {
		t.Fatalf("references after acquire: %d %v", n, ok)
	}
	g, err := u.Gate()
	if err != nil {
		t.Fatal(err)
	}
	g.SetReady(false)
	if err := u.Validate(); err == nil {
		t.Fatal("Validate of an unready gate succeeded")
	}
	if err := u.Release(); err != nil {
		t.Fatal(err)
	}
	uReleased = true
	if n, ok := shared.pool.References(key); ok || n != 0 {
		t.Fatalf("pool entry stayed after failed Validate + Release: %d %v", n, ok)
	}
	select {
	case <-u.(*gateUse).session.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("session did not stop after the failed Validate's Release")
	}
}

// TestMultipleSiteBlocksShareOneInstance: one Caddyfile with two site blocks
// that both name the same schild.yaml, loaded into Caddy, makes one Schild
// instance (one gate, refcount 2); both sites serve through it; cleanup
// releases each hold and the shared instance stops only after the last.
func TestMultipleSiteBlocksShareOneInstance(t *testing.T) {
	backend, _ := e2eBackend(t)
	site := writeSite(t, "")
	port1, port2 := testport.Free(t), testport.Free(t)
	_, p1, _ := net.SplitHostPort(port1)
	_, p2, _ := net.SplitHostPort(port2)
	text := `{
	auto_https off
	admin off
}
http://a.example.test:` + p1 + ` {
	schild {
		config ` + site.cfgPath + `
	}
	reverse_proxy ` + strings.TrimPrefix(backend.URL, "http://") + `
}
http://b.example.test:` + p2 + ` {
	schild {
		config ` + site.cfgPath + `
	}
	reverse_proxy ` + strings.TrimPrefix(backend.URL, "http://") + `
}
`
	cfg := adaptedCaddyfile(t, text)
	key, _, err := instanceKey(site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatalf("caddy.Load: %v", err)
	}
	defer func() { _ = caddy.Stop() }()
	waitTCP(t, "127.0.0.1:"+p1, 30*time.Second)
	waitTCP(t, "127.0.0.1:"+p2, 30*time.Second)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if n, ok := shared.pool.References(key); ok && n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("two site blocks sharing one schild.yaml did not reach refcount 2")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if code, body := doHost(t, "a.example.test:"+p1, "127.0.0.1:"+p1, "/hello", "198.51.100.23"); code != 200 || body != "app ok" {
		t.Fatalf("site 1: %d %q", code, body)
	}
	if code, body := doHost(t, "b.example.test:"+p2, "127.0.0.1:"+p2, "/hello", "198.51.100.23"); code != 200 || body != "app ok" {
		t.Fatalf("site 2: %d %q", code, body)
	}
	// One reload without schild: both handlers clean up; the last release
	// stops the shared instance.
	noSchild := adaptedCaddyfile(t, `{
	auto_https off
	admin off
}
http://a.example.test:`+p1+` {
	reverse_proxy `+strings.TrimPrefix(backend.URL, "http://")+`
}
`)
	if err := caddy.Load(noSchild, true); err != nil {
		t.Fatalf("reload without schild: %v", err)
	}
	deadline = time.Now().Add(30 * time.Second)
	for {
		if _, ok := shared.pool.References(key); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("shared pool entry still present after reload without schild")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if dashboardStatus(t, site.dash) != 0 {
		t.Fatal("dashboard listener still open after the last handler cleanup")
	}
	if err := caddy.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	waitNoSchildGoroutines(t, 60*time.Second)
}

// doHost sends a request to addr with Host host (the site block's match), as
// the e2e helper do does for a.example.test.
func doHost(t *testing.T, host, addr, path, xff string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Forwarded-For", xff)
	var resp *http.Response
	var err error
	for range 200 {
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

// TestSessionConcurrentLifecycleAndTmpdirStack: Start/Running/Cleanup called
// concurrently never race, and TMPDIR claimed by two live BodyTemp sessions
// is restored stepwise: freeing A while B is alive leaves TMPDIR on B (not on
// A's now deleted directory); freeing B restores the value TMPDIR had before.
func TestSessionConcurrentLifecycleAndTmpdirStack(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	origDir := t.TempDir()
	t.Setenv("TMPDIR", origDir)
	orig := os.Getenv("TMPDIR")
	if orig != origDir {
		t.Fatalf("TMPDIR = %q, want %q", orig, origDir)
	}
	cfgA := writeSiteAt(t, dirA, testport.Free(t), testport.Free(t), "")
	cfgB := writeSiteAt(t, dirB, testport.Free(t), testport.Free(t), "")

	a, err := app.NewSession(t.Context(), app.SessionOptions{ConfigPath: cfgA, BodyTemp: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Cleanup() })
	dirAEnv := app.BodyTempDir(filepath.Join(dirA, "data"))
	if got := os.Getenv("TMPDIR"); got != dirAEnv {
		t.Fatalf("TMPDIR after session A build = %q, want %q", got, dirAEnv)
	}
	b, err := app.NewSession(t.Context(), app.SessionOptions{ConfigPath: cfgB, BodyTemp: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Cleanup() })
	dirBEnv := app.BodyTempDir(filepath.Join(dirB, "data"))
	if got := os.Getenv("TMPDIR"); got != dirBEnv {
		t.Fatalf("TMPDIR after session B build = %q, want %q", got, dirBEnv)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = a.Running()
			_ = a.Start()
			_ = a.Running()
		}()
	}
	wg.Wait()
	if !a.Running() {
		t.Fatal("session A not running after concurrent Start")
	}
	// Free A while B is alive: TMPDIR must stay on B.
	if err := a.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("TMPDIR"); got != dirBEnv {
		t.Fatalf("TMPDIR after freeing A while B alive = %q, want %q (B)", got, dirBEnv)
	}
	if err := b.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("TMPDIR"); got != orig {
		t.Fatalf("TMPDIR after freeing B = %q, want original %q", got, orig)
	}
}

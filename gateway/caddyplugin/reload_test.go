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
// a config whose listener is busy) must not leave the previous live session
// stopped behind the old Caddy config (the "zombie gate"). The previous
// session stays running and serving, and a failed load leaves no pool
// reference behind.
func TestFailedReloadKeepsPreviousSession(t *testing.T) {
	site := writeSite(t, "")
	u1 := loadSite(t, site.cfgPath)
	s1 := sessionOf(u1)
	key := site.dataDir()
	if !s1.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("first session not serving")
	}
	// refused loads the schild.yaml at path as Caddy does and wants an error.
	refused := func(path, what string) {
		t.Helper()
		a, err := provisionSite(t, path)
		if err == nil {
			err = a.Start()
			_ = a.Cleanup()
		}
		if err == nil {
			t.Errorf("load with %s succeeded", what)
		}
		if !s1.Running() || dashboardStatus(t, site.dash) != http.StatusOK {
			t.Fatalf("failed reload (%s) degraded the previous session", what)
		}
		if n, _ := states.References(key); n != 1 {
			t.Fatalf("pool references after the failed reload (%s): %d", what, n)
		}
	}

	// (1) Reload to YAML that config.ParseSite rejects.
	badPath := filepath.Join(site.dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("listen: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused(badPath, "invalid YAML")

	// (2) Reload to a different schild.yaml for the same data directory whose
	// dashboard listener is already taken.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	busyDir := filepath.Join(site.dir, "busy")
	badListen := writeSiteAt(t, busyDir, busy.Addr().String(), site.metrics, "")
	// Same data dir as the running session (storage.path = site.dir/data).
	raw, err := os.ReadFile(badListen)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), filepath.Join(busyDir, "data"), key, 1))
	if err := os.WriteFile(badListen, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	refused(badListen, "a busy dashboard listener")

	// A handler of the old config still reaches its gate.
	if gateOf(t, u1) != s1.Gate {
		t.Fatal("the old config lost its gate after the failed reload")
	}
	if err := u1.Cleanup(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s1.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("session did not stop after the last Cleanup")
	}
}

// TestFailedCheckReleasesPoolHold: a missing schild.yaml never takes a pool
// hold. A load on a gate that is not ready fails, its Cleanup gives its hold
// back, and the last Cleanup stops the session.
func TestFailedCheckReleasesPoolHold(t *testing.T) {
	site := writeSite(t, "")
	if _, err := provisionSite(t, filepath.Join(site.dir, "missing.yaml")); err == nil {
		t.Fatal("load of a missing config succeeded")
	}
	states.Range(func(k, _ any) bool {
		t.Errorf("the failed load holds the state of %v", k)
		return true
	})

	u := loadSite(t, site.cfgPath)
	key := site.dataDir()
	if n, ok := states.References(key); !ok || n != 1 {
		t.Fatalf("references after the load: %d %v", n, ok)
	}
	gateOf(t, u).SetReady(false)
	if _, err := provisionSite(t, site.cfgPath); err == nil {
		t.Fatal("load on an unready gate succeeded")
	}
	if n, _ := states.References(key); n != 1 {
		t.Fatalf("references after the failed load: %d", n)
	}
	sess := sessionOf(u)
	if err := u.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if n, ok := states.References(key); ok || n != 0 {
		t.Fatalf("pool entry stayed after the last Cleanup: %d %v", n, ok)
	}
	select {
	case <-sess.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("session did not stop after the last Cleanup")
	}
}

// TestMultipleSiteBlocksShareOneInstance: one Caddyfile with two site blocks
// that both name the same schild.yaml, loaded into Caddy, makes one Schild
// instance (one gate, one hold of the config); both sites serve through it;
// a config without schild releases the hold and the shared instance stops.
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
	key := site.dataDir()
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatalf("caddy.Load: %v", err)
	}
	defer func() { _ = caddy.Stop() }()
	waitTCP(t, "127.0.0.1:"+p1, 30*time.Second)
	waitTCP(t, "127.0.0.1:"+p2, 30*time.Second)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if n, ok := states.References(key); ok && n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("two site blocks of one config do not share one hold")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if code, body := doHost(t, "a.example.test:"+p1, "127.0.0.1:"+p1, "/hello", "198.51.100.23"); code != 200 || body != "app ok" {
		t.Fatalf("site 1: %d %q", code, body)
	}
	if code, body := doHost(t, "b.example.test:"+p2, "127.0.0.1:"+p2, "/hello", "198.51.100.23"); code != 200 || body != "app ok" {
		t.Fatalf("site 2: %d %q", code, body)
	}
	// One reload without schild: the cleanup of the first config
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
		if _, ok := states.References(key); !ok {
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

	a, err := app.New(t.Context(), app.Options{ConfigPath: cfgA, BodyTemp: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Stop() })
	dirAEnv := app.BodyTempDir(filepath.Join(dirA, "data"))
	if got := os.Getenv("TMPDIR"); got != dirAEnv {
		t.Fatalf("TMPDIR after session A build = %q, want %q", got, dirAEnv)
	}
	b, err := app.New(t.Context(), app.Options{ConfigPath: cfgB, BodyTemp: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Stop() })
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
	if err := a.Destruct(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("TMPDIR"); got != dirBEnv {
		t.Fatalf("TMPDIR after freeing A while B alive = %q, want %q (B)", got, dirBEnv)
	}
	if err := b.Destruct(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("TMPDIR"); got != orig {
		t.Fatalf("TMPDIR after freeing B = %q, want original %q", got, orig)
	}
}

package caddyplugin

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/module_settings"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/body_temp"
)

// TestFailedReloadKeepsPreviousSession: a reload that fails (a wrong
// setting, or a config whose listener is busy) must not leave the previous live session
// stopped behind the old Caddy config (the "zombie gate"). The previous
// session stays running and serving, and a failed load leaves no pool
// reference behind.
func TestFailedReloadKeepsPreviousSession(t *testing.T) {
	site := writeSite(t)
	u1 := loadSite(t, site.dir)
	s1 := sessionOf(u1)
	key := site.dataDir()
	if stopped(s1) || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("first session not serving")
	}
	// refused loads the settings as Caddy does and wants an error.
	refused := func(what string) {
		t.Helper()
		a, err := provisionSite(t, site.dir)
		if err == nil {
			err = a.Start()
			_ = cleanUp(a)
		}
		if err == nil {
			t.Errorf("load with %s succeeded", what)
		}
		if code := dashboardStatus(t, site.dash); stopped(s1) || code != http.StatusOK {
			t.Fatalf("failed reload (%s) degraded the previous session: stopped %v, dashboard answers %d", what, stopped(s1), code)
		}
		if n, _ := states.References(key); n != 1 {
			t.Fatalf("pool references after the failed reload (%s): %d", what, n)
		}
	}

	settingsAt(t, site.dir, "hot_path", `{"no_such_setting": 1}`)
	refused("an unknown setting")
	settingsAt(t, site.dir, "hot_path", `{}`)

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	dashboardAt(t, site.dir, busy.Addr().String())
	refused("a busy dashboard listener")

	// A handler of the old config still reaches its gate.
	if gateOf(t, u1) != gateIn(s1) {
		t.Fatal("the old config lost its gate after the failed reload")
	}
	if err := cleanUp(u1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s1.Stopped():
	case <-time.After(30 * time.Second):
		t.Fatal("session did not stop after the last Cleanup")
	}
}

// TestFailedCheckReleasesPoolHold: a config with a wrong setting never takes a
// pool hold. A load on a gate that is not ready fails, its Cleanup gives its hold
// back, and the last Cleanup stops the session.
func TestFailedCheckReleasesPoolHold(t *testing.T) {
	site := writeSite(t)
	settingsAt(t, site.dir, "hot_path", `{"no_such_setting": 1}`)
	if _, err := provisionSite(t, site.dir); err == nil {
		t.Fatal("load of a wrong setting succeeded")
	}
	settingsAt(t, site.dir, "hot_path", `{}`)
	states.Range(func(k, _ any) bool {
		t.Errorf("the failed load holds the state of %v", k)
		return true
	})

	u := loadSite(t, site.dir)
	key := site.dataDir()
	if n, ok := states.References(key); !ok || n != 1 {
		t.Fatalf("references after the load: %d %v", n, ok)
	}
	gateOf(t, u).SetReady(false)
	if _, err := provisionSite(t, site.dir); err == nil {
		t.Fatal("load on an unready gate succeeded")
	}
	if n, _ := states.References(key); n != 1 {
		t.Fatalf("references after the failed load: %d", n)
	}
	sess := sessionOf(u)
	if err := cleanUp(u); err != nil {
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
// with schild, loaded into Caddy, makes one Schild
// instance (one gate, one hold of the config); both sites serve through it;
// a config without schild releases the hold and the shared instance stops.
func TestMultipleSiteBlocksShareOneInstance(t *testing.T) {
	backend, _ := e2eBackend(t)
	site := writeSite(t)
	port1, port2 := testport.Free(t), testport.Free(t)
	_, p1, _ := net.SplitHostPort(port1)
	_, p2, _ := net.SplitHostPort(port2)
	text := `{
	auto_https off
	admin off
}
http://a.example.test:` + p1 + ` {
	schild
	reverse_proxy ` + strings.TrimPrefix(backend.URL, "http://") + `
}
http://b.example.test:` + p2 + ` {
	schild
	reverse_proxy ` + strings.TrimPrefix(backend.URL, "http://") + `
}
`
	cfg := adaptedCaddyfile(t, withOptions(t, text, site.dir, site.dataDir()))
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
	req := hostRequest(host, addr, path, xff)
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

func hostRequest(host, addr, path, xff string) *http.Request {
	req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Forwarded-For", xff)
	return req
}

// overOneConnection returns a doHost for / that sends every request over one connection to
// addr, opened now. While a config loads, Caddy may listen on addr with the old and the new
// server at once, and the kernel picks one for a new connection. After its first answer this
// connection belongs to the server that runs now.
func overOneConnection(t *testing.T, addr string) func(host string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	answers := bufio.NewReader(conn)
	return func(host string) (int, string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		req := hostRequest(host, addr, "/", "")
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(answers, req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
}

// TestTmpdirStack: TMPDIR claimed by two live BodyTemp gateways is restored
// stepwise: freeing A while B is alive leaves TMPDIR on B (not on A's now
// deleted directory); freeing B restores the value TMPDIR had before.
func TestTmpdirStack(t *testing.T) {
	t.Setenv(crowdsec.TestURLEnv, "http://127.0.0.1:9") // tests never reach the real hub
	dirA, dirB := t.TempDir(), t.TempDir()
	origDir := t.TempDir()
	t.Setenv("TMPDIR", origDir)
	orig := os.Getenv("TMPDIR")
	if orig != origDir {
		t.Fatalf("TMPDIR = %q, want %q", orig, origDir)
	}
	optionsFor := func(dir string) core.Options {
		settings := gateway_settings.GatewaySettings{NodeName: "plugin-test", DataDir: filepath.Join(dir, "data")}
		settings.SetDefaults()
		return core.Options{Settings: settings, BodyTemp: true, NoListeners: true, Modules: modulesForTest(t)}
	}

	gw, err := core.NewGateway(t.Context(), optionsFor(dirA))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Stop() })
	dirAEnv := body_temp.Dir(filepath.Join(dirA, "data"))
	if got := os.Getenv("TMPDIR"); got != dirAEnv {
		t.Fatalf("TMPDIR after session A build = %q, want %q", got, dirAEnv)
	}
	b, err := core.NewGateway(t.Context(), optionsFor(dirB))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Stop() })
	dirBEnv := body_temp.Dir(filepath.Join(dirB, "data"))
	if got := os.Getenv("TMPDIR"); got != dirBEnv {
		t.Fatalf("TMPDIR after session B build = %q, want %q", got, dirBEnv)
	}

	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	// Free A while B is alive: TMPDIR must stay on B.
	gw.Stop()
	if got := os.Getenv("TMPDIR"); got != dirBEnv {
		t.Fatalf("TMPDIR after freeing A while B alive = %q, want %q (B)", got, dirBEnv)
	}
	b.Stop()
	if got := os.Getenv("TMPDIR"); got != orig {
		t.Fatalf("TMPDIR after freeing B = %q, want original %q", got, orig)
	}
}

// modulesForTest are the modules of a gateway without Caddy. They end with the test.
func modulesForTest(t *testing.T) core.LoadedModules {
	factories := caddymodule.Modules()
	settings, err := module_settings.Fill(factories, nil)
	if err != nil {
		t.Fatal(err)
	}
	return core.LoadedModules{Factories: factories, Settings: settings, AtConfigEnd: func(f func() error) {
		t.Cleanup(func() {
			if err := f(); err != nil {
				t.Error(err)
			}
		})
	}}
}

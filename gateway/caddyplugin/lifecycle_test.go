package caddyplugin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hot_pathtest"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// testSite is a gateway in the Caddy of an operator who wrote the sites himself, with its
// directories. The settings of its modules lie in files in dir (settingsAt).
type testSite struct {
	dir     string
	dash    string
	metrics string
}

func (s *testSite) dataDir() string { return filepath.Join(s.dir, "data") }

// writeSite writes the settings of such a gateway, with free listeners.
func writeSite(t *testing.T) *testSite {
	t.Helper()
	t.Setenv(crowdsec.TestURLEnv, "http://127.0.0.1:9") // tests never reach the real hub
	s := &testSite{dir: t.TempDir(), dash: testport.Free(t), metrics: testport.Free(t)}
	dashboardAt(t, s.dir, s.dash)
	metricsAt(t, s.dir, s.metrics)
	return s
}

// dashboardAt is the address of the dashboard in every config the tests make for dir.
func dashboardAt(t *testing.T, dir, addr string) {
	t.Helper()
	settingsAt(t, dir, "dashboard", fmt.Sprintf(`{"listen": %q}`, addr))
}

// metricsAt is the address of the metrics, as dashboardAt has that of the dashboard.
func metricsAt(t *testing.T, dir, addr string) {
	t.Helper()
	settingsAt(t, dir, "metrics", fmt.Sprintf(`{"listen": %q}`, addr))
}

// settingsAt are the settings of a module, as dashboardAt has those of the dashboard.
func settingsAt(t *testing.T, dir, module, settings string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, module+settingsFile), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
}

const settingsFile = ".settings.json"

// withoutWaitingPage is a change that a reload takes over. gateIn(gw).WaitingPage says
// whether it is in force.
func withoutWaitingPage(t *testing.T, dir string) {
	t.Helper()
	settingsAt(t, dir, "hot_path", `{"waiting_page": false}`)
}

// settingsOf are the settings of the modules in dir (settingsAt), by their name. The agent
// API gets a port of its own, always the same for one dir.
func settingsOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	settings := map[string]string{
		"waf":      `{"eval_timeout_ms": 5000}`, // a busy machine
		"agentapi": fmt.Sprintf(`{"listen": %q}`, agentAddr(t, dir)),
	}
	files, err := filepath.Glob(filepath.Join(dir, "*"+settingsFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		settings[strings.TrimSuffix(filepath.Base(file), settingsFile)] = string(text)
	}
	for name := range settings {
		if caddymodule.Modules()["schild."+name] == nil {
			delete(settings, name) // this test binary lacks the module
		}
	}
	return settings
}

// modulesOfTest lists every module of the build with its settings in dir.
func modulesOfTest(t *testing.T, dir string) map[string]any {
	t.Helper()
	list := map[string]any{}
	for id := range caddymodule.Modules() {
		list[strings.TrimPrefix(id, "schild.")] = map[string]any{}
	}
	for name, settings := range settingsOf(t, dir) {
		list[name] = json.RawMessage(settings)
	}
	return list
}

// appOf is the app schild of a gateway with its data in dir, and with settings of modules.
func appOf(dir string, modules map[string]any) map[string]any {
	return map[string]any{"node_name": "plugin-test", "data_dir": filepath.Join(dir, "data"), "modules": modules}
}

// siteConfig is a Caddy config with the gateway of dir. apps are more apps of the config, or
// an app schild in place of the one of dir.
func siteConfig(t *testing.T, dir string, apps map[string]any) []byte {
	t.Helper()
	all := map[string]any{"schild": appOf(dir, modulesOfTest(t, dir))}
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

var agentAddrs sync.Map // directory of the settings -> address

func agentAddr(t *testing.T, dir string) string {
	t.Helper()
	if addr, ok := agentAddrs.Load(dir); ok {
		return addr.(string)
	}
	addr, _ := agentAddrs.LoadOrStore(dir, testport.Free(t))
	return addr.(string)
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

// provisionSite provisions a config with the gateway of dir and starts
// nothing, as `caddy validate` does. After an error Caddy has cleaned it up.
func provisionSite(t *testing.T, dir string) (*App, error) {
	t.Helper()
	var cfg caddy.Config
	if err := json.Unmarshal(siteConfig(t, dir, nil), &cfg); err != nil {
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
	t.Cleanup(func() { _ = cleanUp(a.(*App)) })
	return a.(*App), nil
}

// cleanUp ends a config once, as Caddy does: a test that ends one by hand
// leaves nothing to do for the end of the test.
func cleanUp(a *App) error {
	if _, done := cleaned.LoadOrStore(a, true); done {
		return nil
	}
	return a.Cleanup()
}

var cleaned sync.Map // *App

// loadSite provisions and starts such a config beside the ones that run.
func loadSite(t *testing.T, dir string) *App {
	t.Helper()
	a, err := provisionSite(t, dir)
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
func gateOf(t *testing.T, a *App) *hot_pathtest.Gate {
	t.Helper()
	g, err := a.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	<-g.Started
	if g.HotPath == nil {
		t.Fatal("no gate after the start")
	}
	return g.HotPath.(*hot_pathtest.HotPathService).Gate()
}

// gateIn is the gate of a running gateway.
func gateIn(gw *core.Gateway) *hot_pathtest.Gate {
	return moduleIn[*hot_pathtest.HotPathService](gw).Gate()
}

// moduleIn is the module of a running gateway that is an M. The test binary has all of them.
func moduleIn[M any](gw *core.Gateway) (found M) {
	for _, m := range gw.RunningModules() {
		if m, ok := m.(M); ok {
			return m
		}
	}
	return found
}

func databaseOf(gw *core.Gateway) *store.Store { return moduleIn[storage.Storage](gw).Database() }

// sessionOf is the running gateway behind a loaded config.
func sessionOf(a *App) *core.Gateway { return a.st.app }

// TestUsagePoolSharesAndReleases: two configs with one data directory share one
// Schild instance (one gate, one SQLite handle, refcount 2); Cleanup of one
// keeps it running; Cleanup of the last stops it (caddy.UsagePool Destruct ->
// App.Stop).
func TestUsagePoolSharesAndReleases(t *testing.T) {
	site := writeSite(t)
	before := runtime.NumGoroutine()

	u1 := loadSite(t, site.dir)
	g1 := gateOf(t, u1)
	key := site.dataDir()
	if n, ok := states.References(key); !ok || n != 1 {
		t.Fatalf("pool references after the first load: %d %v", n, ok)
	}
	u2 := loadSite(t, site.dir)
	if g1 != gateOf(t, u2) {
		t.Fatal("a second load of the same config made a second gate")
	}
	if n, _ := states.References(key); n != 2 {
		t.Fatalf("pool references after the second load: %d", n)
	}
	if sessionOf(u1) != sessionOf(u2) {
		t.Fatal("a second load of the same config made a second session")
	}
	sess := sessionOf(u1)
	if stopped(sess) {
		t.Fatal("session not running")
	}
	if w := dashboardStatus(t, site.dash); w != http.StatusOK {
		t.Fatalf("dashboard before release: %d", w)
	}
	inFlight, err := u1.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	// One Cleanup: still running.
	if err := cleanUp(u1); err != nil {
		t.Fatal(err)
	}
	if n, _ := states.References(key); n != 1 {
		t.Fatalf("pool references after the first Cleanup: %d", n)
	}
	if stopped(sess) || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("session stopped before its last Cleanup")
	}
	// Last Cleanup: Destruct stops it.
	if err := cleanUp(u2); err != nil {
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
	if now := inFlight.HotPath.(*hot_pathtest.HotPathService).Gate(); now != g1 {
		t.Fatalf("gate after Cleanup: %p, want %p", now, g1)
	}
	waitGoroutines(t, before, 60*time.Second)
}

// TestStatesEndAfterTheGateway: what the modules took for a config is given back once,
// and only when the gateway that uses it has stopped.
func TestStatesEndAfterTheGateway(t *testing.T) {
	a := loadSite(t, writeSite(t).dir)
	gateway, givenBack := sessionOf(a), 0
	a.modules.AtConfigEnd(func() error {
		givenBack++
		select {
		case <-gateway.Stopped():
		default:
			t.Error("given back while the gateway runs")
		}
		return nil
	})
	if err := cleanUp(a); err != nil {
		t.Fatal(err)
	}
	if givenBack != 1 {
		t.Errorf("given back %d times, want once", givenBack)
	}
}

// TestChangedConfigKeepsTheState: a reload after a setting changed
// takes the settings over into the running instance of the data directory:
// same gate, same session. The Cleanup of the old config leaves the new
// settings in force, and a stop ends the instance.
func TestChangedConfigKeepsTheState(t *testing.T) {
	site := writeSite(t)
	if err := caddy.Load(siteConfig(t, site.dir, nil), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	s1 := sessionOfPool(t, site.dataDir())
	g1 := gateIn(s1)
	if !g1.WaitingPage() {
		t.Fatal("waiting page off before the change")
	}
	withoutWaitingPage(t, site.dir)
	if err := caddy.Load(siteConfig(t, site.dir, nil), true); err != nil {
		t.Fatal(err)
	}
	// Load has ended the old config.
	if s2 := sessionOfPool(t, site.dataDir()); s2 != s1 || gateIn(s2) != g1 {
		t.Fatal("a changed setting replaced the running instance")
	}
	if n, _ := states.References(site.dataDir()); n != 1 {
		t.Fatalf("pool references after the reload: %d", n)
	}
	if stopped(s1) || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("the cleanup of the old config stopped the instance")
	}
	if g1.WaitingPage() {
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

// TestReloadRefusesAnotherDataDirectory: the database and the counters lie in the data
// directory. A reload that names another one is refused by name and starts no second gateway.
func TestReloadRefusesAnotherDataDirectory(t *testing.T) {
	site := writeSite(t)
	config := siteConfig(t, site.dir, nil)
	if err := caddy.Load(config, true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	s1 := sessionOfPool(t, site.dataDir())
	other := filepath.Join(site.dir, "other")
	err := caddy.Load(bytes.ReplaceAll(config, []byte(site.dataDir()), []byte(other)), true)
	if err == nil || !strings.Contains(err.Error(), "a reload cannot change data_dir") {
		t.Errorf("%v, want a refusal that names data_dir", err)
	}
	if _, err := os.Stat(other); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused reload made the directory: %v", err)
	}
	if stopped(s1) || dashboardStatus(t, site.dash) != http.StatusOK {
		t.Fatal("the refused reload stopped the instance")
	}
}

// TestFailedLoadLeavesTheSettings: another app of the new config does not
// start, so Caddy keeps the old config. The settings of the new one never
// come into force. Caddy starts the apps in random order, so this runs until
// schild has been started before the app that fails.
func TestFailedLoadLeavesTheSettings(t *testing.T) {
	site := writeSite(t)
	if err := caddy.Load(siteConfig(t, site.dir, nil), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	s1 := sessionOfPool(t, site.dataDir())
	g1 := gateIn(s1)
	withoutWaitingPage(t, site.dir)
	bad := siteConfig(t, site.dir, failingApps(t))
	for range 10 {
		if err := caddy.Load(bad, true); err == nil {
			t.Fatal("a config with a busy address started")
		}
		if !g1.WaitingPage() {
			t.Fatal("the failed load changed a setting")
		}
		if stopped(s1) || dashboardStatus(t, site.dash) != http.StatusOK {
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
	site := writeSite(t)
	a, err := provisionSite(t, site.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(site.dataDir()); !os.IsNotExist(err) {
		t.Fatalf("Provision made the data directory: %v", err)
	}
	if dashboardStatus(t, site.dash) != 0 {
		t.Fatal("Provision opened the dashboard")
	}
	if err := cleanUp(a); err != nil {
		t.Fatal(err)
	}
	if _, ok := states.References(site.dataDir()); ok {
		t.Fatal("pool entry left after Cleanup")
	}
}

// TestProvisionOpensNothingInACluster: Caddy writes the keys of session
// tickets and the local CA into the storage of a group while it provisions a
// config. That does not start the gateway either.
func TestProvisionOpensNothingInACluster(t *testing.T) {
	site := writeSite(t)
	root := t.TempDir()
	var cfg caddy.Config
	b := siteConfig(t, site.dir, map[string]any{
		"pki": map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}},
		"tls": map[string]any{"session_tickets": map[string]any{"key_source": map[string]any{"provider": "distributed"}}},
	})
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.StorageRaw = json.RawMessage(fmt.Sprintf(`{"module": "schild_cluster", "root": %q}`, root))
	if err := caddy.Validate(&cfg); err != nil {
		t.Fatal(err)
	}
	for _, written := range []string{"stek", "pki"} {
		if _, err := os.Stat(filepath.Join(root, written)); err != nil {
			t.Fatalf("Caddy wrote nothing, so this test shows nothing: %v", err)
		}
	}
	if _, err := os.Stat(site.dataDir()); !os.IsNotExist(err) {
		t.Fatalf("the check started a gateway: %v", err)
	}
}

// TestProvisionChecksTheDatabase: `caddy validate` refuses a database the
// start could not use, and leaves no file behind.
func TestProvisionChecksTheDatabase(t *testing.T) {
	site := writeSite(t)
	if err := os.MkdirAll(site.dataDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(site.dataDir(), "schild.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	check := func(what, want string) {
		t.Helper()
		_, err := provisionSite(t, site.dir)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Fatalf("%s: %v, want %q", what, err, want)
		}
	}
	setVersion := func(v int) {
		t.Helper()
		if _, err := st.DB().Exec(fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
			t.Fatal(err)
		}
	}
	// Open in another process, as next to a gateway that runs.
	check("a good database", "")
	setVersion(99)
	check("one of a newer release", "newer schild")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	check("one of a newer release, closed", "newer schild")
	files, err := os.ReadDir(site.dataDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("the check left files behind: %v", files)
	}
	if err := os.WriteFile(db, []byte(strings.Repeat("this is no database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	check("a broken one", "schild.db")
	if err := os.Remove(db); err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", "file:"+db)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile("../feature/storage/store/testdata/schild_db_v2.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(string(schema)); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	check("one of an older release, which the start upgrades", "")
}

// TestStartGivesTheGateway: Provision gives the other modules nothing yet,
// Start gives them the gateway. A failed start gives them none, and they do
// not wait for it.
func TestStartGivesTheGateway(t *testing.T) {
	for _, fail := range []bool{false, true} {
		site := writeSite(t)
		a, err := provisionSite(t, site.dir)
		if err != nil {
			t.Fatal(err)
		}
		g, err := a.Acquire()
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-g.Started:
			t.Fatal("started before Start")
		default:
		}
		if dashboardStatus(t, site.dash) != 0 {
			t.Fatal("the dashboard listens before Start")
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
		<-g.Started
		if (g.HotPath == nil) != fail {
			t.Fatalf("hot path %v, want failure %v", g.HotPath, fail)
		}
		if err := cleanUp(a); err != nil {
			t.Fatal(err)
		}
		if _, ok := states.References(site.dataDir()); ok {
			t.Fatal("pool entry left after Cleanup")
		}
	}
}

// dashboardStatus returns the HTTP status of the dashboard health endpoint,
// or 0 when the listener is closed.
func dashboardStatus(t *testing.T, addr string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		t.Logf("dashboard: %v", err)
		return 0
	}
	_ = c.Close()
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Logf("dashboard: %v", err)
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

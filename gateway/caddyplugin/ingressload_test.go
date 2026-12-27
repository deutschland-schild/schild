//go:build !release

package caddyplugin

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/routes"
	_ "github.com/deutschland-schild/schild/gateway/feature/accesslock/caddymodule" // the module schild.accesslock
	_ "github.com/deutschland-schild/schild/gateway/feature/agent_api/caddymodule"  // the module schild.agent_api
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	_ "github.com/deutschland-schild/schild/gateway/feature/audit_log/caddymodule" // the module schild.audit_log
	_ "github.com/deutschland-schild/schild/gateway/feature/behaviour/caddymodule" // the module schild.behaviour
	_ "github.com/deutschland-schild/schild/gateway/feature/cluster/caddymodule"   // the module schild.cluster
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	_ "github.com/deutschland-schild/schild/gateway/feature/dashboard/caddymodule"      // the module schild.dashboard
	_ "github.com/deutschland-schild/schild/gateway/feature/dynamic_routes/caddymodule" // the module schild.dynamic_routes
	_ "github.com/deutschland-schild/schild/gateway/feature/hot_path/caddymodule"       // the handler and the directive
	_ "github.com/deutschland-schild/schild/gateway/feature/metrics/caddymodule"        // the module schild.metrics
	_ "github.com/deutschland-schild/schild/gateway/feature/monitoring/caddymodule"     // the module schild.monitoring
	_ "github.com/deutschland-schild/schild/gateway/feature/storage/caddymodule"        // the module schild.storage
	_ "github.com/deutschland-schild/schild/gateway/feature/waf/caddymodule"            // the module schild.waf
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// ingressSite is a gateway that runs from a Caddyfile, as
// `schild run` starts it.
type ingressSite struct {
	t               *testing.T
	dir, addr, port string
	dash            string
	backend         string
	caddyfile       string
	relativeDir     string            // the data_dir of the Caddyfile, when it is not dir
	modules         map[string]string // the settings of modules, by their name, before those in dir
	app             *core.Gateway
}

func startIngress(t *testing.T, hosts ...string) *ingressSite {
	t.Helper()
	s := writeIngress(t, hosts...)
	s.start(s.dir)
	return s
}

// start runs the gateway on dataDir.
func (s *ingressSite) start(dataDir string) {
	t := s.t
	t.Helper()
	if err := s.reload(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	waitTCP(t, s.addr, 10*time.Second)
	s.app = sessionOfPool(t, dataDir)
}

// writeIngress writes the files of such a gateway and starts nothing.
func writeIngress(t *testing.T, hosts ...string) *ingressSite {
	t.Helper()
	backend, _ := e2eBackend(t)
	s := &ingressSite{t: t, dir: socketDir(t), addr: testport.Free(t), backend: strings.TrimPrefix(backend.URL, "http://")}
	_, s.port, _ = net.SplitHostPort(s.addr)
	s.caddyfile = filepath.Join(s.dir, "Caddyfile")
	s.write(s.caddyfile, s.text(hosts...))
	s.dash = testport.Free(t)
	dashboardAt(t, s.dir, s.dash)
	metricsAt(t, s.dir, testport.Free(t))
	return s
}

func (s *ingressSite) write(path, text string) {
	s.t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// text is a Caddyfile with a website for each host.
func (s *ingressSite) text(hosts ...string) string {
	out := "{\n\tauto_https off\n}\n"
	for _, h := range hosts {
		out += fmt.Sprintf("http://%s:%s {\n\tschild\n\treverse_proxy %s\n}\n", h, s.port, s.backend)
	}
	return out
}

// adapt writes the settings into the Caddyfile and reads it as `schild reload` does.
func (s *ingressSite) adapt() ([]byte, error) {
	s.t.Helper()
	s.writeSettings()
	return adaptFile(s.t, s.caddyfile)
}

// writeSettings writes the global option schild into the Caddyfile, in place of the one that
// an earlier call wrote.
func (s *ingressSite) writeSettings() {
	s.t.Helper()
	text, err := os.ReadFile(s.caddyfile)
	if err != nil {
		s.t.Fatal(err)
	}
	settings := settingsOf(s.t, s.dir)
	maps.Copy(settings, s.modules)
	s.write(s.caddyfile, withSettings(s.t, string(text), cmp.Or(s.relativeDir, s.dir), settings))
}

// reload is `schild reload`.
func (s *ingressSite) reload() error {
	cfg, err := s.adapt()
	if err != nil {
		return err
	}
	return caddy.Load(cfg, true)
}

// serves checks which hosts are websites of the gateway.
func (s *ingressSite) serves(hosts ...string) {
	s.t.Helper()
	var got []string
	for _, w := range s.app.Websites().Websites {
		got = append(got, w.ID)
	}
	if strings.Join(got, " ") != strings.Join(hosts, " ") {
		s.t.Fatalf("websites %v, want %v", got, hosts)
	}
}

func (s *ingressSite) lock(website string) {
	s.t.Helper()
	lockWebsite(s.t, s.app, website)
}

// lockCommand sends a command of `schild lock` to gw, with the message it has on the socket.
func lockCommand(ctx context.Context, gw *core.Gateway, op, message string) error {
	if resp := gw.Control(ctx, host_commands.Request{Op: op, Body: []byte(message)}); !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

func unlockWebsite(ctx context.Context, gw *core.Gateway, website string) error {
	return lockCommand(ctx, gw, "access_remove", fmt.Sprintf(`{"website": %q}`, website))
}

// lockWithPassword is `schild lock on` for a whole website.
func lockWithPassword(ctx context.Context, gw *core.Gateway, website string) error {
	return lockCommand(ctx, gw, "access_set", fmt.Sprintf(`{"website": %q, "scope": "site", "password": "correct horse battery"}`, website))
}

func lockWebsite(t *testing.T, gw *core.Gateway, website string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- lockWithPassword(ctx, gw, website) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("an access lock cannot be set: a load kept the lock around it")
	}
}

// route is a dynamic route for host to the backend of the test.
func (s *ingressSite) route(host string) routes.Route {
	return routes.Route{ID: host, Hosts: []string{host + ":" + s.port}, Upstreams: []string{"http://" + s.backend}, TLS: routes.TLSOff}
}

// putRoute and deleteRoute are the calls of the route API, as the dashboard
// hands them to the module schild.dynamic_routes.
func (s *ingressSite) putRoute(ctx context.Context, r routes.Route) error {
	return s.callRoute(ctx, http.MethodPut, r)
}

func (s *ingressSite) deleteRoute(ctx context.Context, id string) error {
	return s.callRoute(ctx, http.MethodDelete, routes.Route{ID: id})
}

// dashboardRoutes are the operations the modules of g add to the dashboard API.
func dashboardRoutes(g *core.Gateway) []dashboard.Endpoint {
	var routes []dashboard.Endpoint
	for _, m := range g.RunningModules() {
		if m, ok := m.(dashboard.ProvidesDashboardEndpoints); ok {
			routes = append(routes, m.DashboardEndpoints()...)
		}
	}
	return routes
}

func (s *ingressSite) callRoute(ctx context.Context, method string, r routes.Route) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	req := httptest.NewRequestWithContext(ctx, method, "/routes/"+r.ID, bytes.NewReader(body))
	req.SetPathValue("id", r.ID)
	for _, rt := range dashboardRoutes(s.app) {
		if rt.Method != method || rt.Path != "/routes/{id}" {
			continue
		}
		w := httptest.NewRecorder()
		rt.Handler(w, req, dashboard.Call{})
		if w.Code >= 300 {
			return fmt.Errorf("%d %s", w.Code, w.Body)
		}
		return nil
	}
	return errors.New("the gateway runs no module schild.dynamic_routes")
}

// TestCaddyfileAndRoutes: `schild reload` and a route each change what runs,
// and each keeps what the other put in force.
func TestCaddyfileAndRoutes(t *testing.T) {
	s := startIngress(t, "a.example.test")
	s.serves("a.example.test")

	s.write(s.caddyfile, s.text("a.example.test", "b.example.test"))
	if err := s.reload(); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test", "b.example.test")

	if err := s.putRoute(t.Context(), s.route("c.example.test")); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test", "b.example.test", "c.example.test")
	if code, body := doHost(t, "c.example.test", s.addr, "/", ""); code != 200 || body != "app ok" {
		t.Fatalf("the route: %d %q", code, body)
	}
	if sessionOfPool(t, s.dir) != s.app {
		t.Fatal("a load made a second gateway")
	}
	s.write(s.caddyfile, s.text("a.example.test"))
	if err := s.reload(); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test", "c.example.test")
	if err := s.deleteRoute(t.Context(), "c.example.test"); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test")
}

// TestLockedWebsiteStays: no way of loading takes a website with an access
// lock away, whether it stands in the Caddyfile or is a route. After the
// refusal another lock can be set.
func TestLockedWebsiteStays(t *testing.T) {
	s := startIngress(t, "a.example.test", "b.example.test", "c.example.test")
	if err := s.putRoute(t.Context(), s.route("d.example.test")); err != nil {
		t.Fatal(err)
	}
	s.lock("b.example.test")
	s.lock("d.example.test")
	if err := s.deleteRoute(t.Context(), "d.example.test"); err == nil || !strings.Contains(err.Error(), "access lock") || !strings.Contains(err.Error(), "d.example.test") {
		t.Fatalf("the removal of the route: %v", err)
	}
	// A lock on a route does not hold up a reload that keeps it.
	s.write(s.caddyfile, s.text("a.example.test", "b.example.test", "c.example.test", "e.example.test"))
	if err := s.reload(); err != nil {
		t.Fatalf("a reload next to a locked route: %v", err)
	}
	s.write(s.caddyfile, s.text("a.example.test", "c.example.test"))
	if err := s.reload(); err == nil || !strings.Contains(err.Error(), "access lock") || !strings.Contains(err.Error(), "b.example.test") {
		t.Fatalf("reload: %v", err)
	}
	s.serves("a.example.test", "b.example.test", "c.example.test", "e.example.test", "d.example.test") // routes come last
	s.lock("c.example.test")
}

// TestLoadOfAnOldStateRefused: a load names the Caddyfile it was made from,
// and the files it read. When either is another one by then, nothing changes.
func TestLoadOfAnOldStateRefused(t *testing.T) {
	s := startIngress(t, "a.example.test")
	imported := filepath.Join(s.dir, "more")
	s.write(imported, fmt.Sprintf("http://b.example.test:%s {\n\tschild\n\treverse_proxy %s\n}\n", s.port, s.backend))
	s.write(s.caddyfile, s.text("a.example.test")+"import "+imported+"\n")
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	s.write(imported, fmt.Sprintf("http://c.example.test:%s {\n\tschild\n\treverse_proxy %s\n}\n", s.port, s.backend))
	if err := caddy.Load(cfg, true); err == nil || !strings.Contains(err.Error(), "changed while it was read") {
		t.Fatalf("a changed import: %v", err)
	}
	s.serves("a.example.test")

	if cfg, err = s.adapt(); err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(replacing(t, cfg, "0000"), true); err == nil || !strings.Contains(err.Error(), "another Caddyfile") {
		t.Fatalf("an old state: %v", err)
	}
	s.serves("a.example.test")
}

// replacing is cfg as a load that started from the Caddyfile with the SHA-256
// sha.
func replacing(t *testing.T, cfg []byte, sha string) []byte {
	t.Helper()
	out := strings.Replace(string(cfg), `"caddyfile":{`, `"caddyfile":{"replaces":"`+sha+`",`, 1)
	if out == string(cfg) {
		t.Fatal("no caddyfile in the config")
	}
	return []byte(out)
}

// TestLoadWithoutItsGateway: a load of the routes made for a running gateway
// starts none when that one is gone.
func TestLoadWithoutItsGateway(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	if err := caddy.Load(replacing(t, cfg, "0000"), true); err == nil || !strings.Contains(err.Error(), "does not run any more") {
		t.Fatalf("a load for a gateway that is gone: %v", err)
	}
}

// TestLoadsAtTheSameTime: reloads, routes and access locks at the same time
// neither block each other nor leave the gateway with websites that Caddy
// does not serve.
func TestLoadsAtTheSameTime(t *testing.T) {
	s := startIngress(t, "a.example.test")
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() { _ = s.reload() })
		wg.Go(func() {
			_ = s.putRoute(t.Context(), s.route(fmt.Sprintf("x%d.example.test", i)))
		})
		wg.Go(func() { _ = unlockWebsite(t.Context(), s.app, "a.example.test") })
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the loads block each other")
	}
	for _, w := range s.app.Websites().Websites {
		if code, _ := doHost(t, w.ID, s.addr, "/", ""); code != 200 {
			t.Errorf("website %s of the gateway: Caddy answers %d", w.ID, code)
		}
	}
}

// TestReloadIsAudited: a reload leaves one config.apply for each file that
// changed (contracts/audit.md section 2). The same files again leave none.
func TestReloadIsAudited(t *testing.T) {
	s := startIngress(t, "a.example.test")
	applied := func() (n int) {
		t.Helper()
		entries, _, err := moduleIn[audit_log.AuditLog](s.app).List(t.Context(), audit_log.Filter{}, "", audit_log.MaxPage)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e["action"] == "config.apply" {
				n++
			}
		}
		return n
	}
	// want waits: entries are moved to the audit log after they are written.
	want := func(what string, n int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for applied() < n && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if got := applied(); got != n {
			t.Fatalf("%s: %d entries config.apply, want %d", what, got, n)
		}
	}
	want("start", 1)
	s.write(s.caddyfile, s.text("a.example.test", "b.example.test"))
	if err := s.reload(); err != nil {
		t.Fatal(err)
	}
	want("the Caddyfile changed", 2)
	if err := s.reload(); err != nil {
		t.Fatal(err)
	}
	want("nothing changed", 2)
}

// TestPortInUse: a reload that adds a port another program holds is refused,
// and no request reaches a site of the refused config.
func TestPortInUse(t *testing.T) {
	s := startIngress(t, "a.example.test")
	for i := range 8 { // Caddy opens the ports in random order
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		s.write(s.caddyfile, s.text("a.example.test", "b.example.test")+
			fmt.Sprintf("http://a.example.test:%s {\n\tschild\n\treverse_proxy %s\n}\n", port, s.backend))
		if err := s.reload(); err == nil {
			t.Fatal("a port in use was accepted")
		}
		_ = ln.Close()
		s.serves("a.example.test")
		for range 30 {
			http.DefaultClient.CloseIdleConnections()
			if _, body := doHost(t, "b.example.test", s.addr, "/", ""); body == "app ok" {
				t.Fatalf("round %d: a site of the refused config answers", i)
			}
		}
	}
}

// TestRelativeDataDirectory: data_dir may be a relative path, for the start and for what comes
// after it.
func TestRelativeDataDirectory(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	data := filepath.Join(s.dir, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(s.dir)
	s.relativeDir = "data"
	s.start(data)
	s.write(s.caddyfile, s.text("a.example.test", "b.example.test"))
	if err := s.reload(); err != nil {
		t.Fatal(err)
	}
	if err := s.putRoute(t.Context(), s.route("c.example.test")); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test", "b.example.test", "c.example.test")
}

// TestOtherEnvironmentIsNamed: a Caddyfile with {$VARIABLE} gives another
// config in a shell that does not have the variables of the gateway. The
// refusal names that cause too.
func TestOtherEnvironmentIsNamed(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	t.Setenv("SCHILD_TEST_REGION", "north")
	s.write(s.caddyfile, strings.Replace(s.text("a.example.test"), "\tschild\n", "\tschild\n\theader X-Region {$SCHILD_TEST_REGION}\n", 1))
	s.start(s.dir)
	t.Setenv("SCHILD_TEST_REGION", "")
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCHILD_TEST_REGION", "north")
	err = caddy.Load(cfg, true)
	if err == nil || !strings.Contains(err.Error(), "changed while it was read") ||
		!strings.Contains(err.Error(), "environment") || !strings.Contains(err.Error(), "systemctl reload schild") {
		t.Fatalf("a Caddyfile read with other variables: %v", err)
	}
}

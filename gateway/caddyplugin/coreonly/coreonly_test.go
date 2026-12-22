// Package coreonly tests the plugin as a build without package standard has
// it: the core and no module. It is a package of its own because importing a
// module, as other tests do, registers it for the whole test binary.
package coreonly

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

const (
	monitoringOff = "monitoring: {enabled: false}\n"
	rulesOff      = "rules: {crs: {state: off}, crowdsec: {state: off}, local: {state: off}}\n"
	behaviourOff  = "behaviour: {preset_limits: off, scenarios: {login_bruteforce: {mode: off}, credential_stuffing: {mode: off}, path_probing: {mode: off}, aggressive_crawl: {mode: off}, waf_repeat: {mode: off}}, " +
		"distributed: {detectors: {route_wave: {mode: off}, account_wave: {mode: off}, shape_wave: {mode: off}, fingerprint_cluster: {mode: off}, inconsistency: {mode: off}}}}\n"
)

// TestCoreHasNoModules: the plugin without package standard registers no
// module. It does not start with a rule repository on, as each is by default:
// nothing would inspect the requests. The same holds for the behaviour rules,
// the rate limits, the monitoring and the agent API. With all of them off it serves the website without rules.
func TestCoreHasNoModules(t *testing.T) {
	if n := len(caddyplugin.Modules()); n != 0 {
		t.Fatalf("%d modules in the core", n)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app ok") }))
	t.Cleanup(backend.Close)
	dir, err := os.MkdirTemp("", "sc") // short enough for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("SCHILD_DATA_DIR", dir)
	addr := testport.Free(t)
	load := func(site string) error {
		cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
		if err != nil {
			t.Fatal(err)
		}
		return caddy.Load(cfg, true)
	}
	site := fmt.Sprintf("config_version: 0\nnode_name: t\nagent_api: {listen: %q}\nlisten: {proxy: %q, dashboard: %q, metrics: %q}\nupstream: {url: %q}\n",
		testport.Free(t), addr, testport.Free(t), testport.Free(t), backend.URL)
	if err := load(site + rulesOff + behaviourOff); err == nil || !strings.Contains(err.Error(), "monitoring.enabled") || !strings.Contains(err.Error(), "schild.monitoring") {
		t.Fatalf("%v, want an error that names monitoring.enabled and the module", err)
	}
	site += monitoringOff
	t.Cleanup(func() { _ = caddy.Stop() })
	for rules, on := range map[string]string{
		"": "rules.crs.state, rules.crowdsec.state, rules.local.state",
		"rules: {crs: {state: detect}, crowdsec: {state: off}, local: {state: off}}\n": "rules.crs.state",
		"rules: {crs: {state: off}, crowdsec: {state: off}}\n":                         "rules.local.state",
	} {
		if err := load(site + rules); err == nil || !strings.Contains(err.Error(), "("+on+")") || !strings.Contains(err.Error(), "schild.waf") {
			t.Fatalf("%q: %v, want an error that names %s and the module", rules, err, on)
		}
		// Refused by the file alone, before anything is opened.
		if left, _ := filepath.Glob(filepath.Join(dir, "*.db")); len(left) != 0 {
			t.Fatalf("the refused start left %v", left)
		}
	}
	// The behaviour rules and rate limits are on by default as well, and each one
	// that is left on is named.
	for behaviour, on := range map[string]string{
		"": "behaviour.preset_limits, behaviour.scenarios.aggressive_crawl.mode",
		strings.Replace(behaviourOff, "path_probing: {mode: off}", "path_probing: {mode: observe}", 1):                                  "(behaviour.scenarios.path_probing.mode)",
		strings.Replace(behaviourOff, "preset_limits: off", "preset_limits: off, preset_limit_modes: {preset-generic-login: block}", 1): "(behaviour.preset_limit_modes.preset-generic-login)",
		strings.Replace(behaviourOff, "preset_limits: off", "preset_limits: off, rate_limits: [{route: /form, limit: 5, per: 1m}]", 1):  "(behaviour.rate_limits config-1)",
		strings.Replace(behaviourOff, "route_wave: {mode: off}", "route_wave: {mode: respond}", 1):                                      "(behaviour.distributed.detectors.route_wave.mode)",
	} {
		if err := load(site + rulesOff + behaviour); err == nil || !strings.Contains(err.Error(), on) || !strings.Contains(err.Error(), "schild.behaviour") {
			t.Fatalf("%q: %v, want an error that names %s and the module", behaviour, err, on)
		}
	}
	// The dashboard is on by default too.
	if err := load(site + rulesOff + behaviourOff); err == nil || !strings.Contains(err.Error(), "dashboard.enabled") || !strings.Contains(err.Error(), "to false") || !strings.Contains(err.Error(), "schild.dashboard") {
		t.Fatalf("%v, want an error that names dashboard.enabled, what to set and the module", err)
	}
	site += "dashboard: {enabled: false}\n"
	// A gateway that belongs to a group never runs alone.
	group := fmt.Sprintf("cluster: {enabled: true, listen: %q, secret_file: %q}\n", testport.Free(t), filepath.Join(dir, "secret"))
	if err := load(site + rulesOff + behaviourOff + group); err == nil || !strings.Contains(err.Error(), "cluster.enabled") || !strings.Contains(err.Error(), "schild.cluster") {
		t.Fatalf("%v, want an error that names cluster.enabled and the module", err)
	}
	// With a Caddyfile the storage of its certificates is of the module as well.
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("{\n\tauto_https off\n}\nhttp://a.example.test:8080 {\n\tschild\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inGroup := strings.NewReplacer("proxy: "+strconv.Quote(addr)+", ", "", "upstream: {url: "+strconv.Quote(backend.URL)+"}", "ingress: {caddyfile: "+caddyfile+"}").Replace(site) + rulesOff + behaviourOff + group
	if _, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(inGroup), map[string]any{"filename": filepath.Join(dir, "schild.yaml")}); err == nil || !strings.Contains(err.Error(), "cluster.enabled") || !strings.Contains(err.Error(), "schild.cluster") {
		t.Fatalf("with a Caddyfile: %v, want an error that names cluster.enabled and the module", err)
	}
	// So is the agent API. Its switch lies in schild.db, so this is the last check.
	if err := load(site + rulesOff + behaviourOff); err == nil || !strings.Contains(err.Error(), "agent_api.enabled") || !strings.Contains(err.Error(), "schild.agentapi") {
		t.Fatalf("%v, want an error that names agent_api.enabled and the module", err)
	}
	if err := load(strings.Replace(site, "agent_api: {", "agent_api: {enabled: false, ", 1) + rulesOff + behaviourOff); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/hello": 200, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E": 200} {
		if got := status(t, "http://"+addr+path); got != want {
			t.Errorf("%s: %d, want %d", path, got, want)
		}
	}
}

// TestRoutesWithoutTheirModule: the start is refused when the data directory
// holds websites that only the module schild.dynamic_routes serves.
func TestRoutesWithoutTheirModule(t *testing.T) {
	dir, err := os.MkdirTemp("", "sc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("SCHILD_DATA_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "routes.json"), []byte(`[{"id": "shop", "hosts": ["shop.example"]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	site := fmt.Sprintf("config_version: 0\nnode_name: t\ndashboard: {enabled: false}\nagent_api: {listen: %q}\nlisten: {proxy: %q, dashboard: %q, metrics: %q}\nupstream: {url: \"http://127.0.0.1:1\"}\n"+rulesOff+behaviourOff+monitoringOff,
		testport.Free(t), testport.Free(t), testport.Free(t), testport.Free(t))
	cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	if err := caddy.Load(cfg, true); err == nil || !strings.Contains(err.Error(), "schild.dynamic_routes") || !strings.Contains(err.Error(), "shop.example") {
		t.Fatalf("got %v, want a refusal that names the module and the website", err)
	}
}

func status(t *testing.T, url string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

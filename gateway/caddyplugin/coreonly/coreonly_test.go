// Package coreonly tests the plugin as a build without package standard has
// it: the core and no module. It is a package of its own because importing a
// module, as other tests do, registers it for the whole test binary.
package coreonly

import (
	"bytes"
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
	rulesOff = "rules: {crs: {state: off}, crowdsec: {state: off}, local: {state: off}}\n"
)

// withoutModules writes the empty list by hand, as an operator who wants none does.
func withoutModules(cfg []byte) []byte { return withModules(cfg, `{}`) }

func withModules(cfg []byte, list string) []byte {
	return bytes.Replace(cfg, []byte(`"config_file":`), []byte(`"modules":`+list+`,"config_file":`), 1)
}

// TestCoreHasNoModules: the plugin without package standard registers no
// module. It does not start with a rule repository on, as each is by default:
// nothing would inspect the requests. The same holds for the behaviour rules
// and the rate limits. With all of them off it serves the website without rules.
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
	listed := false // the config has the list "modules": {}
	load := func(site string) error {
		cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
		if err != nil {
			t.Fatal(err)
		}
		if listed {
			cfg = withoutModules(cfg)
		}
		return caddy.Load(cfg, true)
	}
	site := fmt.Sprintf("config_version: 0\nnode_name: t\nlisten: {proxy: %q, metrics: %q}\nupstream: {url: %q}\n",
		addr, testport.Free(t), backend.URL)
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
	// The behaviour rules and rate limits are on by default as well. Only a config that
	// lists its modules runs without them.
	if err := load(site + rulesOff); err == nil || !strings.Contains(err.Error(), "schild.behaviour") || !strings.Contains(err.Error(), "apps.schild.modules") {
		t.Fatalf("%v, want an error that names the module and the list", err)
	}
	listed = true
	// A gateway that belongs to a group never runs alone: settings of a module that the
	// build lacks are refused, by Caddy and by the adapter, which reads them first.
	group := fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, testport.Free(t), filepath.Join(dir, "secret"))
	refusesGroup := func(yaml string) {
		t.Helper()
		adapter, file := caddyconfig.GetAdapter("schild"), map[string]any{"filename": filepath.Join(dir, "schild.yaml")}
		cfg, _, err := adapter.Adapt([]byte(yaml), file)
		if err != nil {
			t.Fatal(err)
		}
		inGroup := withModules(cfg, `{"cluster":`+group+`}`)
		if err := caddy.Load(inGroup, true); err == nil || !strings.Contains(err.Error(), "schild.cluster") {
			t.Fatalf("%v, want an error that names the module", err)
		}
		if _, _, err := adapter.Adapt(inGroup, file); err == nil || !strings.Contains(err.Error(), "schild.cluster") {
			t.Fatalf("the adapter: %v, want an error that names the module", err)
		}
	}
	refusesGroup(site + rulesOff)
	// With a Caddyfile the storage of its certificates is of the module as well.
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("{\n\tauto_https off\n}\nhttp://a.example.test:8080 {\n\tschild\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refusesGroup(strings.NewReplacer("proxy: "+strconv.Quote(addr)+", ", "", "upstream: {url: "+strconv.Quote(backend.URL)+"}", "ingress: {caddyfile: "+caddyfile+"}").Replace(site) + rulesOff)
	if err := load(site + rulesOff); err != nil {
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
	site := fmt.Sprintf("config_version: 0\nnode_name: t\nlisten: {proxy: %q, metrics: %q}\nupstream: {url: \"http://127.0.0.1:1\"}\n"+rulesOff,
		testport.Free(t), testport.Free(t))
	cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	cfg = withoutModules(cfg)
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

package caddyplugin

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// socketDir is a data directory with a path short enough for a socket.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// adaptSite is `--adapter schild`, with a port of its own for the agent API.
func adaptSite(t *testing.T, path string, body []byte) ([]byte, error) {
	t.Helper()
	b, _, err := caddyconfig.GetAdapter("schild").Adapt(body, map[string]any{"filename": path})
	if err != nil {
		return b, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["apps"].(map[string]any)["schild"].(map[string]any)["modules"].(map[string]any)["agentapi"] = map[string]any{"listen": agentAddr(t, path)}
	return json.Marshal(cfg)
}

// adaptWithSettings puts settings of modules, by their name, into the config of the
// adapter, and has it make the config anew with them.
func adaptWithSettings(t *testing.T, path string, body []byte, settings map[string]string) ([]byte, error) {
	t.Helper()
	cfg, err := adaptSite(t, path, body)
	if err != nil || len(settings) == 0 {
		return cfg, err
	}
	return adaptSite(t, filepath.Join(filepath.Dir(path), "caddy.json"), withSettings(t, cfg, settings))
}

// withSettings puts settings of modules into cfg, as an operator edits the file.
func withSettings(t *testing.T, cfg []byte, settings map[string]string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	loaded := m["apps"].(map[string]any)["schild"].(map[string]any)["modules"].(map[string]any)
	for name, s := range settings {
		loaded[name] = json.RawMessage(s)
	}
	edited, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return edited
}

// TestAdapterTakesEveryValidSite: every schild.yaml the contract calls valid
// becomes a Caddy config with the app schild, a site listener and the admin
// API on a socket (AC-12 of RFC-0153). The Caddyfile the vectors name is a
// test file here.
func TestAdapterTakesEveryValidSite(t *testing.T) {
	files, err := filepath.Glob("../../contracts/vectors/config-schild/valid/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("shop.example {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".json"), func(t *testing.T) {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var v struct {
				Input map[string]any `json:"input_decoded"`
			}
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatal(err)
			}
			if ing, ok := v.Input["ingress"].(map[string]any); ok && ing["caddyfile"] != nil {
				ing["caddyfile"] = caddyfile
			}
			body, err := json.Marshal(v.Input)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := adaptSite(t, "/etc/schild/schild.yaml", body)
			if hc, _ := v.Input["host_check"].(map[string]any); hc["agents"] != nil {
				// Valid in the contract and refused by this version (ADR-0012).
				if err == nil || !strings.Contains(err.Error(), "host_check.agents") {
					t.Fatalf("agents: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var c struct {
				Admin struct{ Listen string }
				Apps  struct {
					HTTP   struct{ Servers map[string]any }
					Schild App
				}
			}
			if err := json.Unmarshal(cfg, &c); err != nil {
				t.Fatal(err)
			}
			if c.Admin.Listen != "unix/"+host_commands.SocketPath(dir)+"|0600" {
				t.Errorf("admin listens on %q", c.Admin.Listen)
			}
			if len(c.Apps.HTTP.Servers) == 0 {
				t.Error("no HTTP server")
			}
			if _, err := parseInstance("schild.yaml", c.Apps.Schild.Site); err != nil {
				t.Errorf("content of schild.yaml in the config: %v", err)
			}
		})
	}
}

// TestAdapterRefusesUnprotectedBackend: a Caddyfile that reaches a backend
// without schild gives no config.
func TestAdapterRefusesUnprotectedBackend(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	cf := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(cf, []byte("shop.example {\n\treverse_proxy 127.0.0.1:9\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := adaptSite(t, "schild.yaml", fmt.Appendf(nil, "config_version: 0\nnode_name: t\ningress: {caddyfile: %s}\n", cf))
	if err == nil || cfg != nil || !strings.Contains(err.Error(), "shop.example") {
		t.Fatalf("config %s, err %v", cfg, err)
	}
}

// TestAdaptedSiteServes loads an adapted schild.yaml: requests pass the gate,
// an attack is blocked, and the admin API answers on its socket, which only
// its owner opens.
func TestAdaptedSiteServes(t *testing.T) {
	for _, mode := range []string{"proxy", "ingress"} {
		t.Run(mode, func(t *testing.T) {
			backend, hits := e2eBackend(t)
			dir, addr := socketDir(t), testport.Free(t)
			t.Setenv("SCHILD_DATA_DIR", dir)
			_, port, _ := net.SplitHostPort(addr)
			site := "config_version: 0\nnode_name: t\n"
			listen := fmt.Sprintf("dashboard: %q, metrics: %q", testport.Free(t), testport.Free(t))
			if mode == "proxy" {
				site += fmt.Sprintf("listen: {proxy: %q, %s}\nupstream: {url: %q}\n", addr, listen, backend.URL)
			} else {
				cf := filepath.Join(dir, "Caddyfile")
				text := fmt.Sprintf("{\n\tauto_https off\n}\nhttp://a.example.test:%s {\n\tschild\n\treverse_proxy %s\n}\n", port, strings.TrimPrefix(backend.URL, "http://"))
				if err := os.WriteFile(cf, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				site += fmt.Sprintf("listen: {%s}\ningress: {caddyfile: %s}\n", listen, cf)
			}
			cfg, err := adaptSite(t, filepath.Join(dir, "schild.yaml"), []byte(site))
			if err != nil {
				t.Fatal(err)
			}
			if err := caddy.Load(cfg, true); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = caddy.Stop() }()
			waitTCP(t, addr, 10*time.Second)
			if code, body := do(t, addr, "/hello", ""); code != 200 || body != "app ok" {
				t.Fatalf("clean: %d %q", code, body)
			}
			if code, _ := do(t, addr, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ""); code != 403 {
				t.Fatalf("attack: %d", code)
			}
			if hits.Load() != 1 {
				t.Fatalf("the application got %d requests, want 1", hits.Load())
			}
			sock := host_commands.SocketPath(dir)
			if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("admin socket: %v %v", fi, err)
			}
			client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", sock)
			}}}
			defer client.CloseIdleConnections()
			resp, err := client.Get("http://127.0.0.1/config/apps/schild/config_file")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("admin API: %d", resp.StatusCode)
			}
		})
	}
}

// TestAdaptedProxyLogs: in proxy mode the config sets the log up, with a
// level of its own for schild.
func TestAdaptedProxyLogs(t *testing.T) {
	site := writeSite(t, "")
	body, err := os.ReadFile(site.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCHILD_LOG_LEVEL", "debug")
	t.Setenv("SCHILD_CADDY_LOG_LEVEL", "")
	t.Setenv("SCHILD_LOG_FORMAT", "")
	cfg, err := adaptSite(t, site.cfgPath, body)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Logging struct {
			Logs map[string]struct {
				Level            string
				Include, Exclude []string
			}
		}
	}
	if err := json.Unmarshal(cfg, &got); err != nil {
		t.Fatal(err)
	}
	schild, other := got.Logging.Logs["schild"], got.Logging.Logs["default"]
	if schild.Level != "DEBUG" || len(schild.Include) != 1 || schild.Include[0] != "schild" {
		t.Errorf("log of schild: %+v", schild)
	}
	if other.Level != "WARN" || len(other.Exclude) != 1 || other.Exclude[0] != "schild" {
		t.Errorf("log of Caddy: %+v", other)
	}
}

// TestAdapterRefusesSiteOnOwnListener: no website shares an address with a
// listener of schild (AC-13 of RFC-0153), in a Caddyfile or without one.
func TestAdapterRefusesSiteOnOwnListener(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	onAgentAPI := filepath.Join(dir, "Caddyfile.agentapi")
	// The agent API has its default here: the adapter gives modules no other settings.
	if err := os.WriteFile(onAgentAPI, []byte("http://shop.example:8789 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cf := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(cf, []byte("http://shop.example:9555 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ingress := "ingress: {caddyfile: " + cf + "}\n"
	for own, site := range map[string]string{
		"listen.dashboard 127.0.0.1:9555": ingress + "listen: {dashboard: \"127.0.0.1:9555\"}\n",
		"listen.metrics 127.0.0.1:9555":   "listen: {proxy: \":9555\", metrics: \"127.0.0.1:9555\"}\nupstream: {url: \"http://127.0.0.1:9\"}\n",
		"listen.health 127.0.0.1:9555":    ingress + "listen: {health: \"127.0.0.1:9555\"}\n",
		"agentapi.listen 127.0.0.1:8789":  "ingress: {caddyfile: " + onAgentAPI + "}\n",
		"":                                ingress,
	} {
		_, err := adaptSite(t, "schild.yaml", []byte("config_version: 0\nnode_name: t\n"+site))
		if own == "" && err != nil || own != "" && (err == nil || !strings.Contains(err.Error(), own)) {
			t.Errorf("%q: %v", own, err)
		}
	}
}

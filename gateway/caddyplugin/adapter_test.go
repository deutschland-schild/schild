package caddyplugin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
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

// adaptFile is `--adapter schild` for the Caddyfile at path.
func adaptFile(t *testing.T, path string) ([]byte, error) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := caddyconfig.GetAdapter("schild").Adapt(body, map[string]any{"filename": path})
	return cfg, err
}

// adaptText is adaptFile for a Caddyfile with text.
func adaptText(t *testing.T, text string) ([]byte, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Caddyfile")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return adaptFile(t, path)
}

// TestAdapterMakesOneConfig: a Caddyfile becomes a Caddy config with its sites, the app schild
// and the admin API on a socket (AC-12 of RFC-0153).
func TestAdapterMakesOneConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	cfg, err := adaptText(t, "{\n\tschild {\n\t\tnode_name web-1\n\t}\n}\nshop.example {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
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
	if app := c.Apps.Schild; app.NodeName != "web-1" || app.Caddyfile == nil || len(app.ModulesRaw) != len(caddymodule.Modules()) {
		t.Errorf("the app schild: %+v", app)
	}
}

// TestAdapterRefusesUnprotectedBackend: a Caddyfile that reaches a backend
// without schild gives no config.
func TestAdapterRefusesUnprotectedBackend(t *testing.T) {
	t.Setenv("SCHILD_DATA_DIR", t.TempDir())
	cfg, err := adaptText(t, "shop.example {\n\treverse_proxy 127.0.0.1:9\n}\n")
	if err == nil || cfg != nil || !strings.Contains(err.Error(), "shop.example") {
		t.Fatalf("config %s, err %v", cfg, err)
	}
}

// TestAdapterRefusesSiteOnOwnListener: no website shares an address with a
// listener of schild (AC-13 of RFC-0153), at its default or where the Caddyfile puts it.
func TestAdapterRefusesSiteOnOwnListener(t *testing.T) {
	t.Setenv("SCHILD_DATA_DIR", t.TempDir())
	for _, c := range []struct{ port, options, refused string }{
		{"9555", "", ""},
		{"9101", "", "metrics.listen 127.0.0.1:9101"},
		{"8789", "", "agentapi.listen 127.0.0.1:8789"},
		{"8788", "", "dashboard.listen 127.0.0.1:8788"},
		{"9555", "health_listen 127.0.0.1:9555", "health_listen 127.0.0.1:9555"},
		{"9555", "dashboard {\n\t\t\tlisten 127.0.0.1:9555\n\t\t}", "dashboard.listen 127.0.0.1:9555"},
		{"8788", "dashboard {\n\t\t\tlisten 127.0.0.1:9555\n\t\t}", ""},
		{"8788", "dashboard {\n\t\t\tenabled off\n\t\t}", ""}, // nobody listens there
	} {
		_, err := adaptText(t, "{\n\tschild {\n\t\t"+c.options+"\n\t}\n}\nhttp://shop.example:"+c.port+" {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
		if c.refused == "" && err != nil || c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("a website on %s with %q: %v", c.port, c.options, err)
		}
	}
}

// TestDashboardAddressRefusedAtTheLoad: the settings of the dashboard are
// checked before anything starts, also against those of other modules.
func TestDashboardAddressRefusedAtTheLoad(t *testing.T) {
	site := writeSite(t)
	agent := agentAddr(t, site.dir)
	t.Setenv("SCHILD_DASHBOARD_ANY_INTERFACE", "")
	for addr, want := range map[string]string{
		agent:          "dashboard.listen " + agent + " equals agentapi.listen",
		"0.0.0.0:8788": "SCHILD_DASHBOARD_ANY_INTERFACE",
		"10.8.0.1:1":   "needs dashboard.tls",
	} {
		dashboardAt(t, site.dir, addr)
		if _, err := provisionSite(t, site.dir); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("dashboard on %s: %v, want an error with %q", addr, err, want)
		}
	}
}

package impl

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/caddymodule" // the module schild.dashboard
)

// TestDashboardSettingsBeforeTheStart: `schild run` and `schild preflight` read the
// settings of the dashboard where they lie, in the JSON config of Caddy, and refuse what
// the gateway would refuse. Beside a schild.yaml the defaults hold.
func TestDashboardSettingsBeforeTheStart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	inJSON := func(settings string) string {
		path := filepath.Join(dir, "caddy.json")
		site := `{"config_version": 0, "node_name": "t", "listen": {"health": "127.0.0.1:8790"}, "upstream": {"url": "http://127.0.0.1:9"}}`
		if err := os.WriteFile(path, fmt.Appendf(nil, `{"apps": {"schild": {"site": %s, "modules": {"dashboard": %s}}}}`, site, settings), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for settings, want := range map[string]string{
		`{"listen": "10.8.0.1:8788"}`:  "needs dashboard.tls",
		`{"listen": "127.0.0.1:8790"}`: "dashboard.listen 127.0.0.1:8790 equals listen.health",
		`{"session_ttl_minutes": 1}`:   "dashboard.session_ttl_minutes",
		`{"no_such_key": 1}`:           "no_such_key",
	} {
		if _, err := BeforeRun(inJSON(settings), slog.Default()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error with %q", settings, err, want)
		}
	}
	for settings, want := range map[string]string{
		`{}`:                           "ok        dashboard on 127.0.0.1:8788",
		`{"listen": "127.0.0.1:8791"}`: "ok        dashboard on 127.0.0.1:8791",
		`{"listen": "0.0.0.0:8788"}`:   "WARN      dashboard on 0.0.0.0:8788: the dashboard is not on loopback",
		`{"listen": "0.0.0.0:8788", "enabled": false}`: "WARN      dashboard on 0.0.0.0:8788 is not loopback",
	} {
		path := inJSON(settings)
		cfg, _, err := caddy_config.LoadSettings(path)
		if err != nil {
			t.Fatal(err)
		}
		modules := checksOfModules()
		if _, err := checkKeys(modules, path, cfg); err != nil {
			t.Fatal(err)
		}
		lines, err := localChecks(modules, cfg, path, dir)
		if out := strings.Join(lines, "\n"); err != nil || !strings.Contains(out, want) {
			t.Errorf("%s: %s, %v\nwant a line with %q", settings, out, err, want)
		}
	}
}

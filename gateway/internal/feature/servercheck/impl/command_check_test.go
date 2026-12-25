package impl

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_cli"
)

// `schild check` writes where the module of the gateway reads.
func TestGatewaySettings(t *testing.T) {
	t.Parallel()
	write := func(name, text string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caddyfile := write("Caddyfile", "shop.example {\n\trespond ok\n}\n")
	site := fmt.Sprintf(`{"config_version": 0, "node_name": "gw-1", "ingress": {"caddyfile": %q}}`, caddyfile)
	caddyJSON := func(settings string) string {
		return write("caddy.json", `{"apps": {"schild": {"site": `+site+`, "modules": {"servercheck": `+settings+`}}}}`)
	}
	defaults := host_cli.GatewaySettings{ReportDir: "/var/lib/schild/host-check", KeepReports: 30, Caddyfile: caddyfile}
	for name, c := range map[string]struct {
		path string
		want host_cli.GatewaySettings
	}{
		"schild.yaml": {write("schild.yaml", site), defaults},
		"no settings": {caddyJSON(`{}`), defaults},
		"settings":    {caddyJSON(`{"report_dir": "/srv/reports", "keep_reports": 5}`), host_cli.GatewaySettings{ReportDir: "/srv/reports", KeepReports: 5, Caddyfile: caddyfile}},
	} {
		if got, err := gatewaySettings(c.path); err != nil || got != c.want {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, c.want)
		}
	}
	if _, err := gatewaySettings(caddyJSON(`{"keep_reports": 366}`)); err == nil {
		t.Error("a value out of range is not refused")
	}
}

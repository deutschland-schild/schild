package internal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/feature/geo/config"
)

func TestDownloadLines(t *testing.T) {
	lines := func(settings config.GeoConfig, getenv func(string) string) string {
		t.Helper()
		module, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "caddy.json")
		if err := os.WriteFile(path, []byte(`{"apps": {"schild": {"modules": {"geo": `+string(module)+`}}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := PreflightChecks().Host(path, getenv)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(out[1:], "\n") // without the line of the database
	}
	if out := lines(config.GeoConfig{Provider: "dbip"}, os.Getenv); out != "" {
		t.Fatalf("dbip has no geo download notes:\n%s", out)
	}
	f := filepath.Join(t.TempDir(), "maxmind.token")
	if err := os.WriteFile(f, []byte(testMMAccount+":"+testMMKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g := config.GeoConfig{DatabaseFile: "/var/lib/schild/geo/geo.mmdb", Provider: "maxmind", TokenFile: f, Databases: []string{"GeoLite2-Country"}, AutoUpdateInterval: caddy.Duration(24 * time.Hour)}
	out := lines(g, func(string) string { return "" })
	if !strings.Contains(out, "readable by other users") || !strings.Contains(out, "ok        geo token from token_file") {
		t.Fatalf("notes:\n%s", out)
	}
	g.TokenFile = ""
	out += lines(g, func(k string) string { return "garbage-no-colon" })
	if !strings.Contains(out, "WARN      geo token ($SCHILD_GEO_TOKEN)") {
		t.Fatalf("notes:\n%s", out)
	}
	for _, s := range []string{testMMKey, "garbage-no-colon"} {
		if strings.Contains(out, s) {
			t.Fatalf("token in preflight output:\n%s", out)
		}
	}
}

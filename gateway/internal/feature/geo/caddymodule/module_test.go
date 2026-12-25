package caddymodule

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
)

// Two configs at the same time, as during a reload, share the state, not the
// database. Another gateway has its own. When the last one is gone,
// so is the state.
func TestStateLivesAsLongAsAConfig(t *testing.T) {
	settings := config.GeoConfig{DBPath: filepath.Join(t.TempDir(), "geo.mmdb")}
	settings.SetDefaults()
	if err := impl.WriteFixture(settings.DBPath); err != nil {
		t.Fatal(err)
	}
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func(gateway *modules.GatewayIdentity) (end func(), service *impl.GeoService) {
		t.Helper()
		gatewayCore := core
		gatewayCore.Gateway = gateway
		c, end := test_config.New(t, gatewayCore)
		s, err := (&GeoServiceFactory{GeoConfig: settings}).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return end, s.(*impl.GeoService)
	}
	uses := func(want int) {
		t.Helper()
		if n := geoStates.References(core.Gateway); n != want {
			t.Errorf("%d configs hold the state, want %d", n, want)
		}
	}
	endFirst, a := load(core.Gateway)
	endSecond, b := load(core.Gateway)
	if a.GeoDatabase == b.GeoDatabase {
		t.Error("two configs have one database")
	}
	endOther, _ := load(new(modules.GatewayIdentity))
	uses(2)
	endOther()
	uses(2)
	endFirst()
	uses(1)
	endSecond()
	uses(0)
}

// Caddy fills the module from its JSON, with the defaults for what is not set.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*GeoServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.geo", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*GeoServiceFactory), nil
	}
	m, err := load(`{"provider": "ipinfo", "refresh_hours": 12}`)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Downloads() || m.RefreshHours != 12 || len(m.Database) != 1 {
		t.Errorf("settings %+v", m.GeoConfig)
	}
	if m, err = load(`{}`); err != nil || m.Downloads() || m.DBPath == "" {
		t.Errorf("without settings: %v, %+v", err, m)
	}
	// The token never lies in a config, and no address is looked up elsewhere.
	for _, refused := range []string{`{"provider": "ip2location"}`, `{"provider": "ipinfo", "token": "TEST-ONLY-NOT-A-TOKEN"}`,
		`{"provider": "maxmind", "license_key": "TEST-ONLY-NOT-A-KEY"}`, `{"provider": "ipinfo", "lookup": "api"}`} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

// `schild preflight` reads the settings from the config of Caddy, and refuses what the
// module would refuse. A schild.yaml has none.
func TestPreflightReadsTheSettings(t *testing.T) {
	lines := func(name, text string) (string, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := new(GeoServiceFactory).PreflightChecks().Host(path, func(string) string { return "" })
		return strings.Join(out, "\n"), err
	}
	if out, err := lines("caddy.json", `{"apps": {"schild": {"modules": {"geo": {"provider": "ipinfo"}}}}}`); err != nil || !strings.Contains(out, "geo provider ipinfo: downloads ipinfo_lite every 24 h") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := lines("schild.yaml", "config_version: 0\nnode_name: gw-1\nupstream: {url: \"http://127.0.0.1:9\"}\n"); err != nil || strings.Contains(out, "geo provider") {
		t.Errorf("schild.yaml: %v\n%s", err, out)
	}
	if _, err := lines("caddy.json", `{"apps": {"schild": {"modules": {"geo": {"refresh_hours": 24}}}}}`); err == nil || !strings.Contains(err.Error(), "geo.refresh_hours") {
		t.Errorf("wrong settings: %v", err)
	}
}

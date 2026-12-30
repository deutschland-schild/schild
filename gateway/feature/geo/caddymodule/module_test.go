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
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/feature/geo/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
)

// Two configs at the same time, as during a reload, share the state, not the
// database. Another gateway has its own. When the last one is gone,
// so is the state.
func TestStateLivesAsLongAsAConfig(t *testing.T) {
	settings := config.GeoConfig{DatabaseFile: filepath.Join(t.TempDir(), "geo.mmdb")}
	settings.SetDefaults()
	if err := internal.WriteFixture(settings.DatabaseFile); err != nil {
		t.Fatal(err)
	}
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func(gateway *modules.GatewayIdentity) (end func(), service *internal.GeoService) {
		t.Helper()
		gatewayCore := core
		gatewayCore.Gateway = gateway
		c, end := test_config.New(t, gatewayCore)
		s, err := (&GeoServiceFactory{GeoConfig: settings}).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return end, s.(*internal.GeoService)
	}
	held := func(want bool) {
		t.Helper()
		if got := test_config.HoldsState(t, geoStates, core.Gateway); got != want {
			t.Errorf("a config holds the state: %v, want %v", got, want)
		}
	}
	endFirst, a := load(core.Gateway)
	endSecond, b := load(core.Gateway)
	if a.GeoDatabase == b.GeoDatabase {
		t.Error("two configs have one database")
	}
	endOther, _ := load(new(modules.GatewayIdentity))
	held(true)
	endOther()
	held(true)
	endFirst()
	held(true)
	endSecond()
	held(false)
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
	m, err := load(`{"provider": "ipinfo", "auto_update_interval": "12h"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Downloads() || m.AutoUpdateInterval != caddy.Duration(12*time.Hour) || len(m.Databases) != 1 {
		t.Errorf("settings %+v", m.GeoConfig)
	}
	if m, err = load(`{}`); err != nil || m.Downloads() || m.DatabaseFile == "" {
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
// module would refuse. A Caddyfile may have none.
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
	if out, err := lines("caddy.json", `{"apps": {"schild": {"modules": {"geo": {"provider": "ipinfo"}}}}}`); err != nil || !strings.Contains(out, "geo provider ipinfo: downloads ipinfo_lite every 1d into") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := lines("Caddyfile", "http://a.example {\n\trespond ok\n}\n"); err != nil || strings.Contains(out, "geo provider") {
		t.Errorf("no settings: %v\n%s", err, out)
	}
	if _, err := lines("caddy.json", `{"apps": {"schild": {"modules": {"geo": {"auto_update_interval": "24h"}}}}}`); err == nil || !strings.Contains(err.Error(), "geo.auto_update_interval") {
		t.Errorf("wrong settings: %v", err)
	}
}

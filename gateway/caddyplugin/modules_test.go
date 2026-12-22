//go:build !release

package caddyplugin

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
)

// The tests of this package run without the modules of these settings: package
// standard adds them. A schild.yaml that switches one on is refused before
// anything starts, and the error names the module. That the core has no module
// at all is a test of package coreonly.
func TestSettingOfAModuleThatIsNotBuiltIn(t *testing.T) {
	for _, c := range []struct{ yaml, setting, module string }{
		{"integration_api: {enabled: true}\n", "integration_api.enabled", "schild.integrationapi"},
		{"export: {otlp: {enabled: true, endpoint: \"http://127.0.0.1:9/v1/logs\"}}\n", "export.otlp.enabled", "schild.export"},
		{"bots: {verify: {fcrdns: true}}\n", "bots.verify.fcrdns", "schild.bots"},
		{"export: {nats: {enabled: true, urls: [\"nats://127.0.0.1:9\"]}}\n", "export.nats.enabled", "schild.export"},
		{"host_check: {}\n", "host_check", "schild.servercheck"},
	} {
		t.Run(c.setting, func(t *testing.T) {
			if Modules()[c.module] != nil {
				t.Fatal("the module is in the build of this test")
			}
			s := writeSite(t, c.yaml)
			_, err := provisionSite(t, s.cfgPath)
			if err == nil || !strings.Contains(err.Error(), c.setting) || !strings.Contains(err.Error(), c.module) {
				t.Fatalf("provision: %v, want an error that names the setting and the module", err)
			}
		})
	}
}

// So is a schild.yaml that has a geo database downloaded.
func TestGeoProviderWithoutTheModule(t *testing.T) {
	s := writeSite(t, "")
	b, err := os.ReadFile(s.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(b), "\ngeo:\n", "\ngeo:\n  provider: ipinfo\n", 1)
	if err := os.WriteFile(s.cfgPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := provisionSite(t, s.cfgPath); err == nil || !strings.Contains(err.Error(), "geo.provider is ipinfo") || !strings.Contains(err.Error(), "schild.geo") {
		t.Fatalf("provision: %v, want an error that names the setting and the module", err)
	}
}

// The monitoring is on by default, and a Caddy config can leave its module out.
func TestMonitoringWithoutTheModule(t *testing.T) {
	s := writeSite(t, "")
	cfg := siteConfig(t, s.cfgPath, map[string]any{"schild": map[string]any{"config_file": s.cfgPath, "modules": map[string]any{"waf": map[string]any{}, "behaviour": map[string]any{}}}})
	t.Cleanup(func() { _ = caddy.Stop() })
	if err := caddy.Load(cfg, true); err == nil || !strings.Contains(err.Error(), "monitoring.enabled") || !strings.Contains(err.Error(), "schild.monitoring") {
		t.Fatalf("load: %v, want an error that names the setting and the module", err)
	}
}

// Without the setting the gateway runs without the module.
func TestCoreRunsWithoutModules(t *testing.T) {
	s := writeSite(t, "integration_api: {enabled: false}\n")
	if err := caddy.Load(siteConfig(t, s.cfgPath, nil), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	g := running(s.dataDir())
	if g == nil {
		t.Fatal("no gateway runs")
	}
	for _, m := range g.RunningModules() {
		if _, ok := m.(agentapi.HasRoutes); ok {
			t.Errorf("%T adds routes to the agent API, and this build has no such module", m)
		}
	}
}

// TestModulesOfTheConfig: a Caddy config can list the modules to run. Without
// a list all of the build run. An unknown name is refused, and so is a reload
// that changes the list; the running config stays.
func TestModulesOfTheConfig(t *testing.T) {
	s := writeSite(t, "monitoring: {enabled: false}\n")
	load := func(list string) error {
		var cfg map[string]any
		if err := json.Unmarshal(siteConfig(t, s.cfgPath, nil), &cfg); err != nil {
			t.Fatal(err)
		}
		if list != "" {
			cfg["apps"].(map[string]any)["schild"].(map[string]any)["modules"] = json.RawMessage(list)
		}
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return caddy.Load(b, true)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	if err := load(`{"no_such_thing": {}}`); err == nil || !strings.Contains(err.Error(), "schild.no_such_thing") {
		t.Fatalf("an unknown module: %v", err)
	}
	if err := load(`{}`); err == nil || !strings.Contains(err.Error(), "rules.crs.state") || !strings.Contains(err.Error(), "schild.waf") {
		t.Fatalf("no module that inspects requests, and the rules are on: %v", err)
	}
	yaml, err := os.ReadFile(s.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	off := strings.Replace(string(yaml), "\nrules:\n  crowdsec: {", "\nrules:\n  crs: {state: off}\n  crowdsec: {state: off, ", 1)
	off = strings.Replace(off, "\n  local: {", "\n  local: {state: off, ", 1)
	off = strings.Replace(off, "\nagent_api: {", "\nagent_api: {enabled: false, ", 1)
	write := func(yaml string) {
		t.Helper()
		if err := os.WriteFile(s.cfgPath, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(off)
	if err := load(`{}`); err == nil || !strings.Contains(err.Error(), "behaviour.scenarios.login_bruteforce.mode") || !strings.Contains(err.Error(), "schild.behaviour") {
		t.Fatalf("no module that applies the behaviour rules, and they are on: %v", err)
	}
	off += "dashboard: {enabled: false}\n"
	write(off + "behaviour:\n  preset_limits: off\n  scenarios: {login_bruteforce: {mode: off}, credential_stuffing: {mode: off}, path_probing: {mode: off}, aggressive_crawl: {mode: off}, waf_repeat: {mode: off}}\n" +
		"  distributed: {detectors: {route_wave: {mode: off}, account_wave: {mode: off}, shape_wave: {mode: off}, fingerprint_cluster: {mode: off}, inconsistency: {mode: off}}}\n")
	if err := load(`{}`); err != nil {
		t.Fatal(err)
	}
	g := running(s.dataDir())
	if n := len(dashboardRoutes(g)); n != 0 {
		t.Fatalf("a config with an empty list has %d routes of modules", n)
	}
	if err := load(""); err == nil || !strings.Contains(err.Error(), "schild.accesslock") {
		t.Fatalf("a reload that adds a module: %v", err)
	}
	if running(s.dataDir()) != g || stopped(g) {
		t.Fatal("the refused reload ended the gateway")
	}
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := load(""); err != nil {
		t.Fatal(err)
	}
	if n := len(dashboardRoutes(running(s.dataDir()))); n == 0 {
		t.Fatal("a config without a list does not run the modules of the build")
	}
}

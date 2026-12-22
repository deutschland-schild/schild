package caddyplugin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// The tests of this package run without the module schild.integrationapi:
// package standard adds it. A schild.yaml that switches it on is refused
// before anything starts, and the error names the module. That the core has no
// module at all is a test of package coreonly.
func TestSettingOfAModuleThatIsNotBuiltIn(t *testing.T) {
	if Modules()["schild.integrationapi"] != nil {
		t.Fatal("the module is in the build of this test")
	}
	s := writeSite(t, "integration_api: {enabled: true}\n")
	_, err := provisionSite(t, s.cfgPath)
	if err == nil || !strings.Contains(err.Error(), "integration_api.enabled") || !strings.Contains(err.Error(), "schild.integrationapi") {
		t.Fatalf("provision: %v, want an error that names the setting and the module", err)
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
	if g == nil || len(g.AgentAPI.ModuleRoutes()) != 0 {
		t.Fatalf("gateway %v, want one without routes of modules", g)
	}
}

// TestModulesOfTheConfig: a Caddy config can list the modules to run. Without
// a list all of the build run. An unknown name is refused, and so is a reload
// that changes the list; the running config stays.
func TestModulesOfTheConfig(t *testing.T) {
	s := writeSite(t, "")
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
	if err := load(`{}`); err != nil {
		t.Fatal(err)
	}
	g := running(s.dataDir())
	if n := len(g.Dashboard.ModuleRoutes()); n != 0 {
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
	if n := len(running(s.dataDir()).Dashboard.ModuleRoutes()); n == 0 {
		t.Fatal("a config without a list does not run the modules of the build")
	}
}

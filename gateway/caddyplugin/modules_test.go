package caddyplugin

import (
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// The tests of this package run in a Caddy with the core alone: package
// standard adds the modules. A schild.yaml that switches one on is refused
// before anything starts, and the error names the module.
func TestSettingOfAModuleThatIsNotBuiltIn(t *testing.T) {
	if n := len(Modules()); n != 0 {
		t.Fatalf("%d modules in the core", n)
	}
	s := writeSite(t, "integration_api: {enabled: true}\n")
	_, err := provisionSite(t, s.cfgPath)
	if err == nil || !strings.Contains(err.Error(), "integration_api.enabled") || !strings.Contains(err.Error(), "schild.integrationapi") {
		t.Fatalf("provision: %v, want an error that names the setting and the module", err)
	}
}

// Without the setting the core runs without the module.
func TestCoreRunsWithoutModules(t *testing.T) {
	s := writeSite(t, "integration_api: {enabled: false}\n")
	if err := caddy.Load(siteConfig(t, s.cfgPath, nil), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	g := running(s.dataDir())
	if g == nil || len(g.AgentAPI.Routes) != 0 {
		t.Fatalf("gateway %v, want one without routes of modules", g)
	}
}

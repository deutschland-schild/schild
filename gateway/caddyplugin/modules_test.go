//go:build !release

package caddyplugin

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// Without the setting the gateway runs without the module.
func TestCoreRunsWithoutModules(t *testing.T) {
	s := writeSite(t, "")
	if err := caddy.Load(siteConfig(t, s.cfgPath, nil), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	g := running(s.dataDir())
	if g == nil {
		t.Fatal("no gateway runs")
	}
	for _, m := range g.RunningModules() {
		if _, ok := m.(agentapi.ProvidesAgentEndpoints); ok {
			t.Errorf("%T adds routes to the agent API, and this build has no such module", m)
		}
	}
}

// TestEveryModuleOfTheBuildRuns: a Caddy config has settings for modules and cannot leave one
// out. An unknown name is refused.
func TestEveryModuleOfTheBuildRuns(t *testing.T) {
	s := writeSite(t, "")
	with := func(settings map[string]any) []byte {
		return siteConfig(t, s.cfgPath, map[string]any{"schild": map[string]any{"config_file": s.cfgPath, "modules": settings}})
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	if err := caddy.Load(with(map[string]any{"no_such_thing": map[string]any{}}), true); err == nil || !strings.Contains(err.Error(), "schild.no_such_thing") {
		t.Fatalf("an unknown module: %v", err)
	}
	want := slices.Sorted(maps.Keys(Modules()))
	for name, app := range map[string]map[string]any{
		"no modules":     {"config_file": s.cfgPath},
		"an empty list":  {"config_file": s.cfgPath, "modules": map[string]any{}},
		"one with a key": {"config_file": s.cfgPath, "modules": map[string]any{"monitoring": map[string]any{"enabled": false}}},
	} {
		// Loaded only: a start would open the default address of the dashboard.
		raw, err := json.Marshal(map[string]any{"apps": map[string]any{"schild": app}})
		if err != nil {
			t.Fatal(err)
		}
		var cfg caddy.Config
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		ctx, err := caddy.ProvisionContext(&cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		loaded, err := ctx.App("schild")
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Sorted(maps.Keys(loaded.(*App).modules.Factories)); !slices.Equal(got, want) {
			t.Errorf("%s: loads %v, want the modules of the build %v", name, got, want)
		}
		if err := loaded.(*App).Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	// Only the addresses are set, and the monitoring counts although nobody named it.
	named := modulesOfTest(t, s.cfgPath)
	delete(named, "monitoring")
	cfg := withDashboard(t, with(named), s.cfgPath)
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatal(err)
	}
	g := running(s.dataDir())
	if g == nil || moduleIn[monitoring.Monitoring](g).Numbers() == nil || moduleIn[monitoring.Monitoring](g).Requests() == nil {
		t.Fatalf("gateway %v does not count without a mention of the module", g)
	}
	// A reload that names it is no other config.
	if err := caddy.Load(withDashboard(t, with(modulesOfTest(t, s.cfgPath)), s.cfgPath), true); err != nil {
		t.Fatal(err)
	}
	if running(s.dataDir()) != g || stopped(g) {
		t.Fatal("the reload replaced the gateway")
	}
}

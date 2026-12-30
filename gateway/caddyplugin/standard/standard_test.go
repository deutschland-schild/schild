package standard

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// This build holds every module, and no DNS provider: one of the operator's
// own would clash with it.
func TestModulesOfTheStandardBuild(t *testing.T) {
	want := []string{"schild.accesslock", "schild.agent_api", "schild.allowlist", "schild.audit_log", "schild.behaviour", "schild.blocked_addresses", "schild.bots", "schild.certificates", "schild.cluster", "schild.crawlers", "schild.dashboard", "schild.dynamic_routes", "schild.events", "schild.export", "schild.geo", "schild.humancheck", "schild.integration_api", "schild.jobs", "schild.limits", "schild.metrics", "schild.monitoring", "schild.released_clients", "schild.server_check", "schild.settings_introspection", "schild.storage", "schild.waf"}
	if got := slices.Sorted(maps.Keys(caddymodule.Modules())); !slices.Equal(got, want) {
		t.Errorf("modules %v, want %v", got, want)
	}
	for _, id := range caddy.Modules() {
		if strings.HasPrefix(id, "dns.providers.") {
			t.Errorf("the standard build registers %s", id)
		}
	}
}

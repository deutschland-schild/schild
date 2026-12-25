package main

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// forbidden are packages schild-agent must never link: the proxy (Caddy),
// the WAF (Coraza, CRS) and the gateway's own parts (app, dashboard,
// gateway side of the agent listener, embedded UI, store). An app VM gets
// the server check and the agent, nothing that could listen or filter.
var forbidden = []string{
	"github.com/caddyserver/",
	"github.com/corazawaf/",
	"github.com/deutschland-schild/schild/gateway/internal/core",
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule",
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf",
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine",
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl",
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/webui",
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck",
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store",
	"modernc.org/sqlite",
}

// allowed are the only packages schild-agent links of the core, which know the place of the
// Caddyfile, and of the module of the server check. Everything else in both is forbidden. Each
// is named in full: a new package stays forbidden.
var allowed = []string{
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings",
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_agent",
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_check",
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_cli",
}

// TestNoProxyDependencies fails when schild-agent links Caddy, Coraza, the
// WAF or the dashboard (go list -deps, both build tag sets).
func TestNoProxyDependencies(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not in PATH")
	}
	for _, tags := range []string{"", "release"} {
		out, err := exec.Command("go", "list", "-deps", "-tags", tags, ".").CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps (tags %q): %v\n%s", tags, err, out)
		}
		deps := strings.Fields(string(out))
		if len(deps) < 10 {
			t.Fatalf("go list -deps returned %d packages", len(deps))
		}
		linked := 0
		for _, d := range deps {
			if slices.Contains(allowed, d) {
				linked++
				continue
			}
			for _, f := range forbidden {
				if d == f || strings.HasPrefix(d, f) && (strings.HasSuffix(f, "/") || strings.HasPrefix(d, f+"/")) {
					t.Errorf("schild-agent (tags %q) links %s", tags, d)
				}
			}
		}
		if linked != len(allowed) {
			t.Errorf("schild-agent (tags %q) links %d of the packages %v", tags, linked, allowed)
		}
	}
}

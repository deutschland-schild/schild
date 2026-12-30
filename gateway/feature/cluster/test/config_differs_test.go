//go:build !release

package test

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
)

// The gateways of a group compare their websites too: a schild block that only one of them has
// is a difference, and the same Caddyfile is none.
func TestAnotherSiteIsAnotherConfig(t *testing.T) {
	_, port, _ := strings.Cut(apptest.FreeAddr(t), ":")
	same := strings.NewReplacer("{port}", port, "{backend}", "127.0.0.1:9").Replace(reload_bench.GroupCaddyfile)
	for name, c := range map[string]struct{ caddyfile, want string }{
		"the same Caddyfile":   {same, "same"},
		"another schild block": {strings.Replace(same, "\tschild\n", "\tschild {\n\t\twaf {\n\t\t\tcrs detect\n\t\t}\n\t}\n", 1), "differs"},
	} {
		t.Run(name, func(t *testing.T) {
			nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
			nodes[0].Caddyfile, nodes[1].Caddyfile = same, c.caddyfile
			for _, g := range nodes {
				// The harness puts paths of the one gateway into these settings.
				g.MoreSettings = map[string]string{"geo": `{}`, "waf": `{"crowdsec":{"auto_update":false}}`}
				g.Start(t)
			}
			config := func(g *group_of_gateways.GroupNode) string {
				for _, m := range group_of_gateways.StateOf(g.H).Status().Members {
					if m.State != "self" {
						return m.Config
					}
				}
				return ""
			}
			for _, g := range nodes {
				g.H.WaitFor(g.Name+" says "+c.want, func() bool { return config(g) == c.want })
			}
		})
	}
}

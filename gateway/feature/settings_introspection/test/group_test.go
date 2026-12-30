//go:build !release

package test

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
)

// Three gateways of a group. The second has another Caddyfile: a mode that is fixed there, another
// backend and another password. The third lacks the module, as a gateway of an earlier release does.
func TestSettingsOfAGroup(t *testing.T) {
	_, port, _ := strings.Cut(apptest.FreeAddr(t), ":")
	caddyfile := func(backend, secret string) string {
		text := strings.NewReplacer("{port}", port, "{backend}", backend).Replace(reload_bench.GroupCaddyfile)
		return strings.Replace(text, "\treverse_proxy", "\theader X-Secret "+secret+"\n\treverse_proxy", 1)
	}
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	crs := []string{`{}`, `{"mode":"detect"}`, `{}`}
	for i, g := range nodes {
		g.Caddyfile = caddyfile("127.0.0.1:9", "geheim-gleich")
		// The harness puts paths of the one gateway into these settings.
		g.MoreSettings = map[string]string{"geo": `{}`, "waf": `{"crs":` + crs[i] + `,"crowdsec":{"auto_update":false}}`}
	}
	nodes[1].Caddyfile = caddyfile("127.0.0.1:10", "geheim-anders")
	nodes[2].Without = "schild.settings_introspection"
	for _, g := range nodes {
		g.Start(t)
	}
	h := nodes[0].H
	h.Login()
	var p page
	h.WaitFor("the answer of web-2", func() bool {
		p = pageOf(t, h)
		return len(p.Gateways) == 3 && p.Gateways[1].State == "known"
	})
	if g := p.Gateways; !g[0].Self || g[0].Name != "web-1" || g[1].Name != "web-2" || g[2].Name != "web-3" || g[2].State != "unknown" {
		t.Errorf("%+v", g)
	}
	website := "shop.example"
	mode := p.row(t, "", "waf.crs.mode")
	if mode.Comparison != "differs" || len(mode.Values) != 2 || mode.Values[0].Value != "block" || mode.Values[0].Source != "default" ||
		mode.Values[1].Value != "detect" || mode.Values[1].Source != "caddyfile" {
		t.Errorf("%+v", mode)
	}
	if proxy := p.row(t, website, "reverse_proxy"); proxy.Comparison != "differs" || proxy.Values[0].Value != "127.0.0.1:9" || proxy.Values[1].Value != "127.0.0.1:10" {
		t.Errorf("%+v", proxy)
	}
	if header := p.row(t, website, "headers"); header.Comparison != "differs" || !header.Values[0].Hidden || !header.Values[1].Hidden {
		t.Errorf("%+v", header)
	}
	if name := p.row(t, "", "node_name"); name.Comparison != "differs" || !name.MeantToDiffer {
		t.Errorf("%+v", name)
	}
	if _, body := h.API("GET", "/settings-introspection", nil); strings.Contains(string(body), "geheim") {
		t.Errorf("a secret: %s", body)
	}
}

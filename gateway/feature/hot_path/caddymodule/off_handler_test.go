package caddymodule

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
)

// TestSchildOff is AC-9 of RFC-0174: a site block that reaches a backend with neither
// `schild` nor `schild off` is refused; with `schild off` it loads, and its requests reach
// no stage of the gate.
func TestSchildOff(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer backend.Close()
	g := embedded_caddy.NewGate(t)
	embedded_caddy.Bind(t, g)
	dir := embedded_caddy.Dir(t)
	addr := testport.Free(t)
	port := embedded_caddy.Port(addr)
	conf := func(status string) string {
		proxy := "\treverse_proxy " + strings.TrimPrefix(backend.URL, "http://") + "\n}\n"
		return "{\n\tauto_https off\n}\n" +
			"http://shop.example.test:" + port + " {\n\tschild\n" + proxy +
			"http://status.example.test:" + port + " {\n" + status + proxy
	}

	_, err := checkedCaddyfile(embedded_caddy.WriteFile(t, dir, "Caddyfile", conf("")), dir)
	if err == nil || !strings.Contains(err.Error(), "status.example.test") || !strings.Contains(err.Error(), "`schild off`") {
		t.Fatalf("neither schild nor schild off: %v", err)
	}
	ing, err := checkedCaddyfile(embedded_caddy.WriteFile(t, dir, "Caddyfile", conf("\tschild off\n")), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := embedded_caddy.Load(ing.JSON); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()

	const attack = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
	c := &http.Client{}
	if r := embedded_caddy.Fetch(t, c, "http://"+addr+attack, "status.example.test:"+port, nil); r.Status != 200 || r.Body != "ok" {
		t.Fatalf("schild off: %+v", r)
	}
	if r := embedded_caddy.Fetch(t, c, "http://"+addr+attack, "shop.example.test:"+port, nil); r.Status != 403 {
		t.Fatalf("schild: %+v", r)
	}
	if n := embedded_caddy.RequestsSettled(t, g, 1); n != 1 {
		t.Fatalf("the gate saw %d requests, want the one of the site with schild", n)
	}
}

func TestSchildOffTakesNothingElse(t *testing.T) {
	for _, directive := range []string{"schild on", "schild off now", "schild off {\n\t\tname shop\n\t}"} {
		dir := t.TempDir()
		_, err := checkedCaddyfile(embedded_caddy.WriteFile(t, dir, "Caddyfile", "http://a.example.test {\n\t"+directive+"\n\trespond 200\n}\n"), dir)
		if err == nil {
			t.Errorf("%q accepted", directive)
		}
	}
}

// TestHandlerNamesItsWebsite: in a Caddy the operator built himself the handlers tell the
// gateway the websites. Caddy's JSON has not gone through the directive, so the name is checked.
func TestHandlerNamesItsWebsite(t *testing.T) {
	g := &gateway_of_config.Gateway{OwnSites: true}
	defer g.UseAsStandIn()()
	for _, name := range []string{"shop", "intranet", "shop", ""} {
		if err := (&Handler{Website: name}).Provision(caddy.Context{}); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"default", "_any", "Shop"} {
		if err := (&Handler{Website: name}).Provision(caddy.Context{}); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
	if got := g.NamedWebsites(); !slices.Equal(got, []string{"intranet", "shop"}) {
		t.Errorf("the websites %v", got)
	}
}

// TestHandlerSiteBlock: a handler with `waf` exposes its JSON block for own Caddyfiles
// and provisions without error under OwnSites; one without `waf` returns nil.
func TestHandlerSiteBlock(t *testing.T) {
	g := &gateway_of_config.Gateway{OwnSites: true}
	defer g.UseAsStandIn()()
	var detect rules.WebsiteEnforcementModes
	detect.Set(rules.RepoCRS, rules.EnforcementDetect)

	plain := &Handler{Website: "shop"}
	if err := plain.Provision(caddy.Context{}); err != nil {
		t.Fatalf("plain Provision: %v", err)
	}
	if got := plain.SiteBlock(); got != nil {
		t.Fatalf("plain.SiteBlock() = %s, want nil", got)
	}

	withWAF := &Handler{Website: "shop", WAF: detect}
	if err := withWAF.Provision(caddy.Context{}); err != nil {
		t.Fatalf("withWAF Provision: %v", err)
	}
	if got := string(withWAF.SiteBlock()); got != `{"waf":{"crs":"detect"}}` {
		t.Fatalf("withWAF.SiteBlock() = %s, want {\"waf\":{\"crs\":\"detect\"}}", got)
	}
}

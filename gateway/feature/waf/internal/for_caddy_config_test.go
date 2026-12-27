package internal

import (
	"maps"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	_ "github.com/deutschland-schild/schild/gateway/feature/hot_path/caddymodule" // the directive schild
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// contracts/website-scope.md section 3: the modes in the site blocks are those of the
// website, whatever schild handler of it names them.
func TestOwnEnforcementModesOfWebsites(t *testing.T) {
	const proxy = "\treverse_proxy 127.0.0.1:9\n"
	set := func(line string) string { return "\tschild {\n\t\trules {\n\t\t\t" + line + "\n\t\t}\n\t}\n" }
	named := func(name, line string) string { return strings.Replace(set(line), "{\n", "{\n\t\tname "+name+"\n", 1) }
	detect := rules.WebsiteEnforcementModes{CRS: rules.EnforcementDetect}
	for _, c := range []struct {
		name, caddyfile string
		want            map[string]rules.WebsiteEnforcementModes
		refused         string
	}{
		{name: "none", caddyfile: "http://a.example.org {\n\tschild\n" + proxy + "}\n"},
		{name: "one website", caddyfile: "http://a.example.org, http://www.example.org {\n" + set("crs detect") + proxy + "}\nhttp://b.example.org {\n\tschild\n" + proxy + "}\n",
			want: map[string]rules.WebsiteEnforcementModes{"a.example.org": detect}},
		{name: "a schild that names none agrees", caddyfile: "http://a.example.org {\n" + set("crs detect") + proxy + "\thandle_errors {\n\t\tschild\n\t\trespond 500\n\t}\n}\n",
			want: map[string]rules.WebsiteEnforcementModes{"a.example.org": detect}},
		{name: "two site blocks with the same", caddyfile: "http://a.example.org {\n" + named("intranet", "crs detect") + proxy + "}\nhttp://b.example.org {\n" + named("intranet", "crs detect") + proxy + "}\n",
			want: map[string]rules.WebsiteEnforcementModes{"intranet": detect}},
		{name: "two site blocks that differ", caddyfile: "http://a.example.org {\n" + named("intranet", "crs detect") + proxy + "}\nhttp://b.example.org {\n" + named("intranet", "crs off") + proxy + "}\n",
			refused: "the website intranet has two different"},
		{name: "a site block without a host", caddyfile: ":8080 {\n" + set("crs detect") + proxy + "}\n", refused: "no website of its own"},
		{name: "a named route", caddyfile: "&(app) {\n" + set("crs detect") + proxy + "}\nhttp://a.example.org {\n\tinvoke app\n}\n", refused: "several of them can use this named route"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			n, err := caddy_config.ConfigFor{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile", c.caddyfile), DataDir: dir}.CheckCaddyfile(nil, nil)
			if err == nil {
				err = CheckCaddyConfig(modules.CaddyConfigFor{Websites: n.Websites})
			}
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("got %v, want an error with %q", err, c.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			of := ownModesOfWebsites{running: func() *modules.WebsitesOfConfig { return n.Websites }}
			if got := of.OfRunningWebsites(); !maps.Equal(got, c.want) {
				t.Errorf("modes %v, want %v", got, c.want)
			}
		})
	}
}

package caddy_config

import (
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

type plainModule struct{}

func (plainModule) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return nil, nil
}

type addsText struct {
	plainModule
	text string
	err  error
}

func (m addsText) SiteBlocks(string) (string, error) { return m.text, m.err }

// The text of each module stays apart. One that cannot say what it adds takes nothing away
// from the others.
func TestSiteBlocksOfEveryModule(t *testing.T) {
	if added, err := siteBlocksOf(map[string]modules.SchildServiceFactory{"schild.a": plainModule{}}, ""); len(added) > 0 || err != nil {
		t.Fatalf("a build without one: %v %v", added, err)
	}
	added, err := siteBlocksOf(map[string]modules.SchildServiceFactory{"schild.a": addsText{text: "a.example {\n}\n"}, "schild.b": plainModule{},
		"schild.c": addsText{text: "c.example {\n}\n"}, "schild.d": addsText{}, "schild.e": addsText{err: errors.New("no table")}}, "")
	if err == nil || !strings.Contains(err.Error(), "module schild.e: no table") {
		t.Errorf("the error of a module: %v", err)
	}
	if len(added) != 2 || added["schild.a"] != "a.example {\n}\n" || added["schild.c"] != "c.example {\n}\n" {
		t.Errorf("added are %v", added)
	}
	const all = "own.example {\n}\n\n\n# The module schild.a added the site blocks below.\na.example {\n}\n\n\n# The module schild.c added the site blocks below.\nc.example {\n}\n"
	if got := string(added.Behind([]byte("own.example {\n}\n"))); got != all {
		t.Errorf("the whole text is\n%s", got)
	}

	// A module changes its own part.
	next := added.With("schild.a", "").With("schild.f", "f.example {\n}\n")
	if !slices.Equal(next.modules(), []string{"schild.c", "schild.f"}) || len(added) != 2 {
		t.Errorf("after a change %v, before it %v", next, added)
	}
}

// AC-12 of RFC-0174: two modules that name the same host are refused, and the error names
// both. So is everything a module may not add, and the error names the module.
func TestSiteBlocksThatAreRefused(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	const own = "http://own.example.test:8080 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	path := embedded_caddy.WriteFile(t, dir, "Caddyfile", own)
	cfg := siteOf(t, "ingress: {caddyfile: "+path+"}\n")
	site := func(address string) string {
		return address + " {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	}
	for _, tc := range []struct {
		name  string
		added SiteBlocksOfModules
		want  []string // parts of the error, none for a config that is taken
	}{
		{"two modules, two hosts", SiteBlocksOfModules{"schild.a": site("http://a.example.test:8080"), "schild.b": site("http://b.example.test:8080")}, nil},
		{"two modules, one host", SiteBlocksOfModules{"schild.a": site("http://a.example.test:8080"), "schild.b": site("http://x.example.test:8080, http://A.example.test:8080")},
			[]string{"schild.a", "schild.b", "a.example.test"}},
		{"two modules, one host in two ways", SiteBlocksOfModules{"schild.a": site("a.example.test:8080"), "schild.b": site("http://a.example.test:8080/path")},
			[]string{"schild.a", "schild.b", "a.example.test"}},
		{"two modules for every host", SiteBlocksOfModules{"schild.a": site("http://"), "schild.b": site(":8080")}, []string{"schild.a", "schild.b", "every host"}},
		{"global options", SiteBlocksOfModules{"schild.a": "{\n\tdebug\n}\n"}, []string{"schild.a", "global options"}},
		{"a snippet", SiteBlocksOfModules{"schild.a": "(part) {\n\tencode\n}\n"}, []string{"schild.a", "the snippet (part)"}},
		{"a named route", SiteBlocksOfModules{"schild.a": "&(part) {\n\tencode\n}\n"}, []string{"schild.a", "the named route"}},
		{"no braces", SiteBlocksOfModules{"schild.a": "http://a.example.test:8080\nrespond hi\n"}, []string{"schild.a", "no braces"}},
		{"a block that does not end", SiteBlocksOfModules{"schild.a": "http://a.example.test:8080 {\n"}, []string{"schild.a"}},
		{"another port", SiteBlocksOfModules{"schild.a": site("http://a.example.test:8080"), "schild.b": site("http://b.example.test:8081")},
			[]string{"schild.b", "the listen addresses change", ":8081"}},
		{"another port by bind", SiteBlocksOfModules{"schild.a": strings.Replace(site("http://a.example.test:8080"), "\tschild", "\tbind 127.0.0.9\n\tschild", 1)},
			[]string{"schild.a", "the listen addresses change"}},
		{"a site of the Caddyfile", SiteBlocksOfModules{"schild.a": site("http://own.example.test:8080")}, []string{"schild.a", "ambiguous site definition"}},
		{"a directive that is not there", SiteBlocksOfModules{"schild.a": "http://a.example.test:8080 {\n\tnowhere\n}\n"}, []string{"schild.a", "nowhere"}},
		{"no schild in front of the backend", SiteBlocksOfModules{"schild.a": strings.Replace(site("http://a.example.test:8080"), "\tschild\n", "", 1)}, []string{"schild"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := ConfigFor{Site: cfg, DataDir: dir, Loaded: onlyHotPath()}.CheckCaddyfile([]byte(own), tc.added)
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				var report strings.Builder
				PrintCaddyfileCheck(&report, cfg, n.Ingress, nil)
				for _, line := range []string{"module    schild.a added the sites of: a.example.test\n", "module    schild.b added the sites of: b.example.test\n"} {
					if !strings.Contains(report.String(), line) {
						t.Errorf("the report lacks %q:\n%s", line, report.String())
					}
				}
				return
			}
			for _, part := range tc.want {
				if err == nil || !strings.Contains(err.Error(), part) {
					t.Fatalf("the error lacks %q: %v", part, err)
				}
			}
		})
	}
}

// A reload is refused when the site blocks of any module are not those the command has read,
// or run and are not stored yet. The error names the module.
func TestSiteBlocksThatChangedMeanwhile(t *testing.T) {
	path := embedded_caddy.WriteFile(t, embedded_caddy.Dir(t), "Caddyfile", "own.example {\n}\n")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	none := SiteBlocksOfModules{} // what the modules of this build say
	other := SiteBlocksOfModules{"schild.b": "b.example {\n}\n"}
	for _, tc := range []struct {
		name          string
		read, running SiteBlocksOfModules
		loading       []string
		refused       bool
	}{
		{"nothing changed", none, none, nil, false},
		{"the command has read others", other, none, nil, true},
		{"others run, and the reload takes them away", none, other, nil, false},
		{"others run and are not stored yet", none, other, []string{"schild.b"}, true},
		{"another module loads", none, other, []string{"schild.a"}, false},
	} {
		file := &Caddyfile{Text: string(text), SiteBlocksOfModules: tc.read}
		err := file.CheckFiles(path, t.TempDir(), InForce{SiteBlocksOfModules: tc.running}, tc.loading)
		if (err != nil) != tc.refused || err != nil && !strings.Contains(err.Error(), "the module schild.b changed") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// Caddy opens port 80 for its redirects to HTTPS, so a module may add a site for http://
// behind a Caddyfile that has sites for HTTPS only. Where Caddy makes no redirects it may not.
func TestSiteBlocksOnThePortOfTheRedirects(t *testing.T) {
	const own, plain = "own.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	for _, tc := range []struct {
		name, options string
		refused       bool
	}{
		{"redirects", "", false},
		{"redirects on another port", "{\n\thttp_port 8080\n}\n", false},
		{"no redirects", "{\n\tauto_https disable_redirects\n}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := embedded_caddy.Dir(t)
			path := embedded_caddy.WriteFile(t, dir, "Caddyfile", tc.options+own)
			_, err := ConfigFor{Site: siteOf(t, "ingress: {caddyfile: "+path+"}\n"), DataDir: dir, Loaded: onlyHotPath()}.CheckCaddyfile([]byte(tc.options+own), SiteBlocksOfModules{"schild.a": plain})
			if tc.refused != (err != nil) || err != nil && !strings.Contains(err.Error(), "the listen addresses change") {
				t.Errorf("got %v", err)
			}
		})
	}
}

// A start leaves out exactly the site blocks that listen elsewhere, whatever their number and
// place. Any other mistake stays in, and the check after it refuses it.
func TestSiteBlocksAStartLeavesOut(t *testing.T) {
	site := func(address string) string {
		return "# about " + address + "\n" + address + " {\n\tschild\n\treverse_proxy 127.0.0.1:9 {\n\t\theader_up Host {upstream_hostport}\n\t}\n}\n"
	}
	const own = "http://own.example.test:8080 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	a, b, c := site("http://a.example.test:8080"), site("http://b.example.test:8080"), site("http://c.example.test:8080")
	x, y := site("http://x.example.test:8081"), site("http://y.example.test:8082")
	broken := SiteBlocksOfModules{"schild.a": x + "http://a.example.test:8080 {\n\tnowhere\n}\n"}
	dir := embedded_caddy.Dir(t)
	f := ConfigFor{Site: siteOf(t, "ingress: {caddyfile: "+embedded_caddy.WriteFile(t, dir, "Caddyfile", own)+"}\n"), DataDir: dir, Loaded: onlyHotPath()}
	for _, tc := range []struct {
		name        string
		added, want SiteBlocksOfModules
		leftOut     []string
	}{
		{"all fit", SiteBlocksOfModules{"schild.a": a + "\n" + b}, SiteBlocksOfModules{"schild.a": a + "\n" + b}, nil},
		{"the first", SiteBlocksOfModules{"schild.a": x + a + b}, SiteBlocksOfModules{"schild.a": a + b}, []string{"x.example.test"}},
		{"two of five", SiteBlocksOfModules{"schild.a": a + x + b + c + y}, SiteBlocksOfModules{"schild.a": a + b + c}, []string{"x.example.test", "y.example.test"}},
		{"all of one module", SiteBlocksOfModules{"schild.a": x, "schild.b": b}, SiteBlocksOfModules{"schild.b": b}, []string{"x.example.test"}},
		{"another mistake", broken, broken, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, leftOut := f.withoutNewAddresses([]byte(own), tc.added)
			if !maps.Equal(got, tc.want) {
				t.Errorf("got %q", got)
			}
			var lines []string
			if leftOut != nil {
				lines = linesOf(leftOut)
			}
			if !slices.EqualFunc(lines, tc.leftOut, strings.Contains) {
				t.Errorf("left out: %q", lines)
			}
		})
	}
}

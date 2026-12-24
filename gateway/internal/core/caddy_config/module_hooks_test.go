package caddy_config

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"
)

// changing and checking are modules with one hook each.
type changing struct {
	plainModule
	change func(next map[string]any) error
}

func (m changing) ChangeCaddyConfig(next map[string]any, _ modules.CaddyConfigFor) error {
	return m.change(next)
}

type checking struct {
	plainModule
	check func(next, running []byte) ([]string, error)
}

func (m checking) CheckCaddyConfig(next, running []byte, _ modules.CaddyConfigFor) ([]string, error) {
	return m.check(next, running)
}

// eachWay runs test for a gateway with a Caddyfile and for one with upstream.url. make is
// the whole way of a config there.
func eachWay(t *testing.T, test func(t *testing.T, make func(loaded map[string]modules.SchildServiceFactory, running []byte) (next []byte, warnings []string, err error))) {
	t.Run("Caddyfile", func(t *testing.T) {
		dir := embedded_caddy.Dir(t)
		p := embedded_caddy.WriteFile(t, dir, "Caddyfile", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
		cfg := siteOf(t, "ingress: {caddyfile: "+p+"}\n")
		test(t, func(loaded map[string]modules.SchildServiceFactory, running []byte) ([]byte, []string, error) {
			n, err := ConfigFor{Site: cfg, DataDir: dir, Loaded: loaded, RunningJSON: running}.CheckCaddyfile(nil, nil)
			if n.Ingress == nil {
				return nil, nil, err
			}
			return n.Ingress.JSON, n.WarningsOfModules, err
		})
	})
	t.Run("upstream.url", func(t *testing.T) {
		cfg, dir := siteOf(t, "upstream: {url: \"http://127.0.0.1:9\"}\n"), t.TempDir()
		test(t, func(loaded map[string]modules.SchildServiceFactory, running []byte) ([]byte, []string, error) {
			f := ConfigFor{Site: cfg, DataDir: dir, Loaded: loaded}
			next, err := f.changedUpstream()
			if err != nil {
				return nil, nil, err
			}
			found := f.checkByModules(next, running, nil)
			return next, found.warnings, found.err
		})
	})
}

func siteOf(t *testing.T, more string) *config.Site {
	t.Helper()
	cfg, err := config.ParseSite([]byte("config_version: 0\nnode_name: t\n" + more))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// AC-11 of RFC-0174: a check sees the change of another module whatever the order of the
// two, and its error refuses the config.
func TestEveryModuleChangesBeforeOneChecks(t *testing.T) {
	eachWay(t, func(t *testing.T, make func(map[string]modules.SchildServiceFactory, []byte) ([]byte, []string, error)) {
		change := changing{change: func(next map[string]any) error {
			next["apps"].(map[string]any)["http"].(map[string]any)["grace_period"] = "7s"
			return nil
		}}
		for _, order := range [][2]string{{"schild.a", "schild.b"}, {"schild.b", "schild.a"}} {
			var saw, runs []byte
			check := checking{check: func(next, running []byte) ([]string, error) {
				saw, runs = next, running
				return []string{"a hint"}, nil
			}}
			next, warnings, err := make(map[string]modules.SchildServiceFactory{order[0]: change, order[1]: check}, []byte(`{"runs":1}`))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(saw), `"grace_period":"7s"`) || string(saw) != string(next) {
				t.Errorf("changed by %s, checked by %s: the check saw %s, the config is %s", order[0], order[1], saw, next)
			}
			if string(runs) != `{"runs":1}` {
				t.Errorf("the check got %q as the config that runs", runs)
			}
			if strings.Join(warnings, "; ") != "a hint" {
				t.Errorf("warnings %q", warnings)
			}

			check.check = func([]byte, []byte) ([]string, error) { return nil, errors.New("not like this") }
			if _, _, err := make(map[string]modules.SchildServiceFactory{order[0]: change, order[1]: check}, nil); err == nil || !strings.Contains(err.Error(), "module "+order[1]+": not like this") {
				t.Errorf("refused by %s: %v", order[1], err)
			}
		}
		refuses := changing{change: func(map[string]any) error { return errors.New("no change possible") }}
		if _, _, err := make(map[string]modules.SchildServiceFactory{"schild.a": refuses}, nil); err == nil || !strings.Contains(err.Error(), "module schild.a: no change possible") {
			t.Errorf("a change that fails: %v", err)
		}
	})
}

// A report shows what every module refuses, not the first one only.
func TestEveryModuleSaysWhatItRefuses(t *testing.T) {
	no := checking{check: func([]byte, []byte) ([]string, error) { return nil, errors.New("no") }}
	eachWay(t, func(t *testing.T, make func(map[string]modules.SchildServiceFactory, []byte) ([]byte, []string, error)) {
		_, _, err := make(map[string]modules.SchildServiceFactory{"schild.a": no, "schild.b": no}, nil)
		if err == nil || !strings.Contains(err.Error(), "module schild.a: no") || !strings.Contains(err.Error(), "module schild.b: no") {
			t.Errorf("%v", err)
		}
	})
}

// The report has a line for each thing a module refuses, as the module says it. The error
// names the module.
func TestTheReportHasALineForEachRefusal(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	two := checking{check: func([]byte, []byte) ([]string, error) { return nil, errors.Join(errors.New("one"), errors.New("two")) }}
	n, err := ConfigFor{Site: siteOf(t, "ingress: {caddyfile: "+p+"}\n"), DataDir: dir, Loaded: map[string]modules.SchildServiceFactory{"schild.a": two}}.CheckCaddyfile(nil, nil)
	if err == nil || err.Error() != "module schild.a: one; two" {
		t.Errorf("%v", err)
	}
	if got := n.Ingress.Check.Errors; !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("lines %q", got)
	}
}

// Threat 2 of RFC-0174: a module that takes the handler schild off a site.
func TestNoModuleTakesTheProtectionOff(t *testing.T) {
	eachWay(t, func(t *testing.T, make func(map[string]modules.SchildServiceFactory, []byte) ([]byte, []string, error)) {
		if _, _, err := make(map[string]modules.SchildServiceFactory{"schild.a": changing{change: func(next map[string]any) error {
			withoutSchild(next)
			return nil
		}}, "schild.hot_path": new(hot_path.HotPathServiceFactory)}, nil); err == nil || !strings.Contains(err.Error(), "without schild") {
			t.Errorf("a site without schild: %v", err)
		}
	})
}

// withoutSchild takes every handler schild out of v.
func withoutSchild(v any) {
	switch v := v.(type) {
	case map[string]any:
		if handle, ok := v["handle"].([]any); ok {
			var others []any
			for _, h := range handle {
				if h.(map[string]any)["handler"] != "schild" {
					others = append(others, h)
				}
			}
			v["handle"] = others
		}
		for _, e := range v {
			withoutSchild(e)
		}
	case []any:
		for _, e := range v {
			withoutSchild(e)
		}
	}
}

// The admin API stays on the socket of the data directory, and the storage root the core
// reports is the one a module has set (ADR-0018).
func TestTheCoreHasTheLastWordOnTheAdminAPI(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	n, err := ConfigFor{Site: siteOf(t, "ingress: {caddyfile: "+p+"}\n"), DataDir: dir, Loaded: map[string]modules.SchildServiceFactory{"schild.a": changing{change: func(next map[string]any) error {
		next["admin"] = map[string]any{"listen": ":2019"}
		next["storage"] = map[string]any{"module": "file_system", "root": "/elsewhere"}
		return nil
	}}}}.CheckCaddyfile(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n.Ingress.StorageRoot != "/elsewhere" {
		t.Errorf("storage root %s", n.Ingress.StorageRoot)
	}
	var m map[string]any
	if err := json.Unmarshal(n.Ingress.JSON, &m); err != nil {
		t.Fatal(err)
	}
	if m["admin"].(map[string]any)["disabled"] != true {
		t.Errorf("admin %v", m["admin"])
	}
	whole, err := AddSchild(m, "/etc/schild/schild.yaml", nil, dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Admin struct{ Listen string } }
	if err := json.Unmarshal(whole, &out); err != nil || !strings.HasPrefix(out.Admin.Listen, "unix/"+dir) || !strings.HasSuffix(out.Admin.Listen, "|0600") {
		t.Errorf("admin listens on %q %v", out.Admin.Listen, err)
	}
}

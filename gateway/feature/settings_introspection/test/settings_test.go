//go:build !release

package test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/lib/caddyfile_settings"
)

// page is the answer of getSettingsIntrospection.
type page struct {
	Gateways []struct {
		ID, Name, State string
		Self            bool
	}
	Settings []row
}

type row struct {
	Area, Place, Path, Comparison string
	MeantToDiffer                 bool `json:"meant_to_differ"`
	Values                        []value
}

type value struct {
	Gateway, Value, Source string
	Hidden                 bool
}

func pageOf(t *testing.T, h *apptest.Harness) page {
	t.Helper()
	status, body := h.API("GET", "/settings-introspection", nil)
	var p page
	if err := json.Unmarshal(body, &p); status != 200 || err != nil {
		t.Fatalf("%d %v %s", status, err, body)
	}
	return p
}

func (p page) row(t *testing.T, place, path string) row {
	t.Helper()
	for _, r := range p.Settings {
		if r.Place == place && r.Path == path {
			return r
		}
	}
	t.Fatalf("no setting %q %q", place, path)
	return row{}
}

func start(t *testing.T) *apptest.Harness {
	password := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(password, []byte("geheim-6"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := apptest.New(t, apptest.Options{Caddyfile: apptest.TwoWebsites, ModuleSettings: map[string]string{
		"waf": `{"crs":{"paranoia_level":2}}`,
		"behaviour": `{"scenarios":{"path_probing":{"count":7}},
			"rate_limits":[{"id":"login","route":"/login","limit":5,"window":"1m","mode":"detect"}]}`,
		"storage": `{"keep_raw_ips":"7d","max_size":5000000000}`,
		"export":  `{"otlp":{"enabled":true,"endpoint":"https://otel.example/v1?token=geheim-2","headers":{"X-Tenant":"geheim-3"},"resource_attributes":{"token":"geheim-4"},"basic_auth":{"username":"geheim-5","password_file":"` + password + `"}}}`,
	}})
	h.Login()
	return h
}

// Where a value comes from: the Caddyfile, the dashboard or the default. A change in the
// dashboard shows at once.
func TestSourceOfASetting(t *testing.T) {
	h := start(t)
	if status, body := h.API("PATCH", "/settings", map[string]map[string]int{"storage": {"keep_events_days": 30}}); status/100 != 2 {
		t.Fatalf("%d %s", status, body)
	}
	p := pageOf(t, h)
	for path, want := range map[string][2]string{
		"storage.max_size":                                 {"5GB", "caddyfile"},
		"storage.keep_raw_ips":                             {"7d", "caddyfile"},
		"storage.keep_events":                              {"30d", "dashboard"},
		"waf.crs.paranoia_level":                           {"2", "caddyfile"},
		"waf.crs.mode":                                     {"block", "default"},
		"behaviour.scenario.path_probing.count":            {"7", "caddyfile"},
		"behaviour.rate_limit.login.window":                {"1m", "caddyfile"},
		"behaviour.distributed.route_tighten.max_duration": {"2h", "default"},
	} {
		got := p.row(t, "", path).Values
		if len(got) != 1 || got[0].Value != want[0] || got[0].Source != want[1] {
			t.Errorf("%s: %+v, want %v", path, got, want)
		}
	}
	if len(p.Gateways) != 1 || !p.Gateways[0].Self {
		t.Errorf("without a group: %+v", p.Gateways)
	}
	if _, body := h.API("GET", "/settings-introspection", nil); strings.Contains(string(body), "geheim") {
		t.Errorf("a secret: %s", body)
	}
}

// The list of a module is read off a copy. It has the values of the module that runs, for every
// module of the build.
func TestCopyIsFilledAsTheRealModule(t *testing.T) {
	h := start(t)
	p := pageOf(t, h)
	shown := map[string]string{}
	for _, r := range p.Settings {
		if r.Area == "schild" && !r.Values[0].Hidden {
			shown[r.Path] = r.Values[0].Value
		}
	}
	var config struct{ Modules map[string]json.RawMessage }
	if err := json.Unmarshal(h.Gateway.Core().SettingsJSON(), &config); err != nil {
		t.Fatal(err)
	}
	changeable := map[string]bool{}
	for _, m := range h.Gateway.RunningModules() {
		m, ok := m.(settings_introspection.ProvidesSettingsIntrospection)
		if !ok {
			continue
		}
		for _, s := range m.SettingsIntrospection().Settings {
			changeable[s.Path] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(config.Modules)) {
		real, err := caddymodule.LoadModule("schild."+name, config.Modules[name])
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range caddyfile_settings.List(reflect.ValueOf(real), config.Modules[name]) {
			path := strings.TrimSuffix(name+"."+s.Path, ".")
			switch got, ok := shown[path]; {
			case s.Dashboard && !changeable[path]:
				t.Errorf("%s: people can change it in the dashboard, and its module does not say it", path)
			case s.Secret || changeable[path]:
			case !ok || got != s.Value && !strings.Contains(s.Value, "://"):
				t.Errorf("%s: %q on the page, %q in the module", path, got, s.Value)
			}
			delete(changeable, path)
		}
	}
	for path := range changeable {
		t.Errorf("%s: a module names it, and the Caddyfile has no such setting", path)
	}
}

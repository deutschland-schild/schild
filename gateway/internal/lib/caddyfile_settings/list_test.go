package caddyfile_settings_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/lib/caddyfile_settings"
)

func (s state) MarshalJSON() ([]byte, error) { return json.Marshal(s.word) }

// What Read takes, List gives back with the same words.
func TestList(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want map[string]string
	}{
		"nothing":            {"mod", map[string]string{}},
		"embedded":           {"mod {\nlisten 127.0.0.1:1\n}", map[string]string{"listen": "127.0.0.1:1"}},
		"numbers":            {"mod {\nminutes 5\nfactor 1.5\n}", map[string]string{"minutes": "5", "factor": "1.5"}},
		"on and off":         {"mod {\nenabled off\n}", map[string]string{"enabled": "off"}},
		"a list":             {"mod {\nhosts a b\n}", map[string]string{"hosts": "a b"}},
		"reads itself":       {"mod {\nstate detect\n}", map[string]string{"state": "detect"}},
		"a size":             {"mod {\nmax_size 64MiB\n}", map[string]string{"max_size": "64MiB"}},
		"a struct":           {"mod {\ntls {\ncert /c\n}\n}", map[string]string{"tls.cert": "/c"}},
		"a map":              {"mod {\nheaders {\nX-A b\n}\n}", map[string]string{"headers.X-A": "b"}},
		"each of a map":      {"mod {\nmode_of a block\n}", map[string]string{"mode_of.a": "block"}},
		"each of a struct":   {"mod {\nscenario crawl {\ncount 1\n}\n}", map[string]string{"scenario.crawl.count": "1"}},
		"each of a list":     {"mod {\nrule a {\nlimit 5\n}\n}", map[string]string{"rule.a.limit": "5"}},
		"blocks with a name": {"mod {\nlimit a {\nlimit 5\n}\n}", map[string]string{"limit.a.limit": "5"}},
		"blocks without one": {"mod {\nentries {\nip 1\n}\nentries {\nip 2\n}\n}", map[string]string{"entries.1.ip": "1", "entries.2.ip": "2"}},
		"behind the name":    {"mod {\napi :1 a b {\nwait 90m\n}\n}", map[string]string{"api": ":1 a b", "api.wait": "1h30m"}},
		"switched on":        {"mod {\napi\n}", map[string]string{"api": "on"}},
		"switched off":       {"mod {\napi off\n}", map[string]string{"api": "off"}},
	} {
		t.Run(name, func(t *testing.T) {
			given, err := read(t, c.text)
			if err != nil {
				t.Fatal(err)
			}
			var s settings
			if err := json.Unmarshal([]byte(given), &s); err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, one := range caddyfile_settings.List(reflect.ValueOf(&s), []byte(given)) {
				if one.Given {
					got[one.Path] = one.Value
				}
			}
			if !maps.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// A default is listed as not given, and nothing of a block that is off.
func TestListOfDefaults(t *testing.T) {
	off, factor := false, 1.5
	s := settings{Minutes: 5, Factor: &factor}
	s.API.Enabled, s.API.Listen = &off, ":1"
	got := map[string]caddyfile_settings.Listed{}
	for _, one := range caddyfile_settings.List(reflect.ValueOf(s), nil) {
		if one.Given {
			t.Errorf("%s is not in the Caddyfile", one.Path)
		}
		got[one.Path] = one
	}
	if m := got["minutes"]; m.Value != "5" || !m.Dashboard {
		t.Errorf("minutes: %+v", m)
	}
	if got["factor"].Value != "1.5" || got["api"].Value != "off" {
		t.Errorf("%+v %+v", got["factor"], got["api"])
	}
	for _, path := range []string{"api.wait", "moved", "-"} {
		if one, ok := got[path]; ok {
			t.Errorf("listed: %+v", one)
		}
	}
}

package internal

import (
	"encoding/json"
	"strings"
	"testing"
)

func known(id string, sites bool, settings ...setting) gateway {
	return gateway{ID: id, Name: id, State: stateKnown, settingsOfGateway: settingsOfGateway{SitesKnown: sites, Settings: settings}}
}

func TestCompare(t *testing.T) {
	mode := settingName{Area: areaSchild, Path: "waf.crs.mode"}
	proxy := settingName{Area: areaWebsite, Place: "shop.example", Path: "reverse_proxy"}
	auth := settingName{Area: areaWebsite, Place: "shop.example", Path: "authentication"}
	key := &[16]byte{1}
	secret := func(value string) setting { return hiddenSetting(auth, asJSON(value), fromCaddyfile).withDigest(key) }
	for name, c := range map[string]struct {
		a, b   gateway
		of     settingName
		want   comparison
		values int
	}{
		"the same":                    {known("a", true, shownSetting(mode, "block", fromDefault)), known("b", true, shownSetting(mode, "block", fromDefault)), mode, same, 2},
		"another value":               {known("a", true, shownSetting(mode, "block", fromDashboard)), known("b", true, shownSetting(mode, "detect", fromCaddyfile)), mode, differs, 2},
		"in one Caddyfile only":       {known("a", true, shownSetting(mode, "block", fromDashboard)), known("b", true, shownSetting(mode, "block", fromCaddyfile)), mode, otherSource, 2},
		"dashboard and default":       {known("a", true, shownSetting(mode, "block", fromDashboard)), known("b", true, shownSetting(mode, "block", fromDefault)), mode, same, 2},
		"one does not have it":        {known("a", true, shownSetting(proxy, "app:80", fromCaddyfile)), known("b", true), proxy, differs, 2},
		"one does not know its sites": {known("a", true, shownSetting(proxy, "app:80", fromCaddyfile)), known("b", false), proxy, same, 1},
		"one does not answer":         {known("a", true, shownSetting(mode, "block", fromDefault)), gateway{ID: "b", State: stateUnknown}, mode, same, 1},
		"another secret":              {known("a", true, secret("one")), known("b", true, secret("two")), auth, differs, 2},
		"the same secret":             {known("a", true, secret("one")), known("b", true, secret("one")), auth, same, 2},
	} {
		for _, got := range compare([]gateway{c.a, c.b}) {
			if got.settingName == c.of && (got.Comparison != c.want || len(got.Values) != c.values) {
				t.Errorf("%s: %s with %d values, want %s with %d", name, got.Comparison, len(got.Values), c.want, c.values)
			}
		}
	}
}

// What another gateway sends is input from outside.
func TestAnswerOfAnotherGateway(t *testing.T) {
	one := `{"area":"schild","path":"waf.crs.mode","value":"block","source":"default"}`
	for name, c := range map[string]struct {
		answer string
		ok     bool
	}{
		"valid":              {`{"sites_known":true,"settings":[` + one + `]}`, true},
		"a later release":    {`{"sites_known":true,"settings":[{"area":"schild","path":"a","new":1}],"new":{}}`, true},
		"no settings":        {`{}`, false},
		"no JSON":            {`x`, false},
		"twice":              {`{"settings":[` + one + `,` + one + `]}`, false},
		"another area":       {`{"settings":[{"area":"x","path":"a"}]}`, false},
		"another source":     {`{"settings":[{"area":"schild","path":"a","source":"x"}]}`, false},
		"no path":            {`{"settings":[{"area":"schild"}]}`, false},
		"a long value":       {`{"settings":[{"area":"schild","path":"a","value":"` + strings.Repeat("x", maxValue+1) + `"}]}`, false},
		"a value and hidden": {`{"settings":[{"area":"schild","path":"a","value":"x","hidden":true}]}`, false},
		"a hidden direction": {`{"settings":[{"area":"schild","path":"a","value":"\u202e"}]}`, false},
		"no digest":          {`{"settings":[{"area":"schild","path":"a","hidden":true,"hidden_digest":"xyz"}]}`, false},
		"too large":          {`{"settings":[` + one + `]}` + strings.Repeat(" ", maxAnswer), false},
	} {
		if got, ok := readAnswer([]byte(c.answer)); ok != c.ok || !ok && got.Settings != nil {
			t.Errorf("%s: %v %+v", name, ok, got)
		}
	}
}

// An answer that would be too large goes without the sites.
func TestLargeAnswer(t *testing.T) {
	here := settingsOfGateway{SitesKnown: true, Settings: []setting{shownSetting(settingName{Area: areaSchild, Path: "a"}, "1", fromDefault)}}
	for i := range maxSettings {
		here.Settings = append(here.Settings, shownSetting(settingName{Area: areaWebsite, Place: "shop.example", Path: strings.Repeat("a", i%200+1) + "b"}, "1", fromCaddyfile))
	}
	raw, err := answerWith(here)
	if err != nil {
		t.Fatal(err)
	}
	var got settingsOfGateway
	if err := json.Unmarshal(raw, &got); err != nil || got.SitesKnown || len(got.Settings) != 1 {
		t.Errorf("%v, sites %v, %d settings", err, got.SitesKnown, len(got.Settings))
	}
}

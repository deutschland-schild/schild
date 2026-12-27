package config

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// load does what Caddy does with the JSON of the module.
func load(t *testing.T, raw string) (WAFConfig, error) {
	t.Helper()
	var c WAFConfig
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return c, err
	}
	c.SetDefaults()
	return c, c.Check()
}

func TestDefaults(t *testing.T) {
	c, err := load(t, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	want := WAFConfig{
		EvalTimeoutMS: 1000, QueueWaitMS: 100,
		CRS:      CRSConfig{LivewireException: new(true)},
		Crowdsec: CrowdsecConfig{AutoUpdate: new(true), AutoUpdateIntervalS: 3600, SettlingS: new(86400)},
		Local:    LocalConfig{Dir: "/etc/schild/rules.d"},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("%+v, want %+v", c, want)
	}
	if crs := c.With(WAFRuntimeConfig{}).CRS; crs.ParanoiaLevel != 1 || crs.InboundAnomalyThreshold != 5 {
		t.Errorf("in force: %+v", crs)
	}
	// What is written out stays, also a zero that means something.
	c, err = load(t, `{"crs": {"livewire_exception": false}, "crowdsec": {"auto_update": false, "settling_s": 0}}`)
	if err != nil || *c.CRS.LivewireException || *c.Crowdsec.AutoUpdate || *c.Crowdsec.SettlingS != 0 {
		t.Errorf("%+v %v", c, err)
	}
}

// A value of the config is fixed, and a change counts for what the config leaves out.
func TestConfigWinsOverChanges(t *testing.T) {
	c, err := load(t, `{"crs": {"mode": "block", "paranoia_level": 1}}`)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := ParseWAFRuntimeConfig([]byte(`{"crs": {"state": "off", "paranoia_level": 3, "inbound_anomaly_threshold": 9}, "local": {"state": "detect"}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := c.With(changes)
	if got.CRS.Mode.String() != "block" || got.CRS.ParanoiaLevel != 1 {
		t.Errorf("a change replaced a value of the config: %+v", got.CRS)
	}
	if got.CRS.InboundAnomalyThreshold != 9 || got.Local.Mode.String() != "detect" || got.Crowdsec.Mode.String() != "detect" {
		t.Errorf("a change is not in force: %+v", got)
	}
	if fixed := c.CRS.FixedNumbers(); !reflect.DeepEqual(fixed, []string{"paranoia_level"}) {
		t.Errorf("fixed: %v", fixed)
	}
}

func TestLimits(t *testing.T) {
	many := func(rule func(i int) string) string {
		list := make([]string, maxDisabledRules+1)
		for i := range list {
			list[i] = rule(i)
		}
		b, _ := json.Marshal(list)
		return string(b)
	}
	for _, c := range []struct{ json, says string }{ // says "": valid
		{`{"crs": {"mode": "off"}, "crowdsec": {"mode": "detect"}, "local": {"mode": "block"}}`, ""},
		{`{"crs": {"mode": "on"}}`, `"on" is no enforcement mode of a rule repository`},
		{`{"crowdsec": {"mode": "enforce"}}`, `"enforce" is no enforcement mode of a rule repository`},
		{`{"local": {"mode": "Block"}}`, `"Block" is no enforcement mode of a rule repository`},
		{`{"crs": {"paranoia_level": 4, "inbound_anomaly_threshold": 100}}`, ""},
		{`{"crs": {"paranoia_level": 5}}`, "waf.crs.paranoia_level"},
		{`{"crs": {"paranoia_level": -1}}`, "waf.crs.paranoia_level"},
		{`{"crs": {"inbound_anomaly_threshold": 101}}`, "waf.crs.inbound_anomaly_threshold"},
		{`{"crs": {"inbound_anomaly_threshold": -1}}`, "waf.crs.inbound_anomaly_threshold"},
		{`{"crs": {"disabled_rules": ["942100"]}}`, ""},
		{`{"crs": {"disabled_rules": ["842100"]}}`, "waf.crs.disabled_rules"},
		{`{"crs": {"disabled_rules": ["9421000"]}}`, "waf.crs.disabled_rules"},
		{`{"crs": {"disabled_rules": ["942100", "942100"]}}`, "waf.crs.disabled_rules"},
		{`{"crs": {"disabled_rules": ` + many(func(i int) string { return strconv.Itoa(900000 + i) }) + `}}`, "waf.crs.disabled_rules"},
		{`{"crowdsec": {"auto_update_interval_s": 300}}`, ""},
		{`{"crowdsec": {"auto_update_interval_s": 604800}}`, ""},
		{`{"crowdsec": {"auto_update_interval_s": 299}}`, "waf.crowdsec.auto_update_interval_s"},
		{`{"crowdsec": {"auto_update_interval_s": 604801}}`, "waf.crowdsec.auto_update_interval_s"},
		{`{"crowdsec": {"settling_s": 2592000}}`, ""},
		{`{"crowdsec": {"settling_s": 2592001}}`, "waf.crowdsec.settling_s"},
		{`{"crowdsec": {"settling_s": -1}}`, "waf.crowdsec.settling_s"},
		{`{"crowdsec": {"pin": "` + strings.Repeat("a1", 20) + `"}}`, ""},
		{`{"crowdsec": {"pin": "` + strings.Repeat("A1", 20) + `"}}`, "waf.crowdsec.pin"},
		{`{"crowdsec": {"pin": "main"}}`, "waf.crowdsec.pin"},
		{`{"crowdsec": {"disabled_rules": ["crowdsecurity/vpatch-CVE-2014-5181"]}}`, ""},
		{`{"crowdsec": {"disabled_rules": ["other/vpatch-x"]}}`, "waf.crowdsec.disabled_rules"},
		{`{"crowdsec": {"disabled_rules": ["crowdsecurity/vpatch-` + strings.Repeat("x", 129) + `"]}}`, "waf.crowdsec.disabled_rules"},
		{`{"crowdsec": {"disabled_rules": ["crowdsecurity/vpatch-a", "crowdsecurity/vpatch-a"]}}`, "waf.crowdsec.disabled_rules"},
		{`{"crowdsec": {"disabled_rules": ` + many(func(i int) string { return "crowdsecurity/vpatch-" + strconv.Itoa(i) }) + `}}`, "waf.crowdsec.disabled_rules"},
		{`{"local": {"dir": "/srv/rules.d", "disabled_rules": ["1", "999999999"]}}`, ""},
		{`{"local": {"dir": "rules.d"}}`, "waf.local.dir"},
		{`{"local": {"dir": "/srv/my rules"}}`, "waf.local.dir"},
		{`{"local": {"dir": "/` + strings.Repeat("x", 512) + `"}}`, "waf.local.dir"},
		{`{"local": {"disabled_rules": ["0"]}}`, "waf.local.disabled_rules"},
		{`{"local": {"disabled_rules": ["1000000000"]}}`, "waf.local.disabled_rules"},
		{`{"local": {"disabled_rules": ["7", "7"]}}`, "waf.local.disabled_rules"},
		{`{"local": {"disabled_rules": ` + many(func(i int) string { return strconv.Itoa(i + 1) }) + `}}`, "waf.local.disabled_rules"},
	} {
		_, err := load(t, c.json)
		if (err != nil) != (c.says != "") || err != nil && !strings.Contains(err.Error(), c.says+": ") {
			t.Errorf("%.80s: %v, want an error of %q", c.json, err, c.says)
		}
	}
}

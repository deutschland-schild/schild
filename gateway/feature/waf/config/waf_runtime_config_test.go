package config

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/deutschland-schild/schild/contract/rules"
)

// What an older version stored is read, and written the same again.
func TestStoredFormat(t *testing.T) {
	for _, stored := range []string{
		`{"crs":{"state":"detect","paranoia_level":2,"inbound_anomaly_threshold":7},"crowdsec":{"state":"block"},"local":{"state":"off"}}`,
		`{"crs":{"paranoia_level":2}}`,
		`{"local":{"state":"off"}}`,
	} {
		c, err := ParseWAFRuntimeConfig(json.RawMessage(stored))
		if err != nil {
			t.Fatal(err)
		}
		if b, err := json.Marshal(c); err != nil || string(b) != stored {
			t.Errorf("%s %v, want %s", b, err, stored)
		}
	}
	for _, none := range []string{"", "{}", `{"crs":{}}`, "null"} {
		c, err := ParseWAFRuntimeConfig(json.RawMessage(none))
		if b, _ := json.Marshal(c); err != nil || string(b) != "{}" {
			t.Errorf("%q: %s %v, want no change", none, b, err)
		}
	}
}

func TestRefusedChanges(t *testing.T) {
	for _, stored := range []string{
		`{"crs":{"state":"on"}}`,
		`{"crowdsec":{"state":""}}`,
		`{"crs":{"paranoia_level":0}}`,
		`{"crs":{"paranoia_level":5}}`,
		`{"crs":{"inbound_anomaly_threshold":101}}`,
		`{"local":{"dir":"/srv"}}`, // only the config says that
		`{"other":{"state":"off"}}`,
		`{"crs":{"state":1}}`,
		`{} {}`,
		`[]`,
		`{`,
	} {
		if c, err := ParseWAFRuntimeConfig(json.RawMessage(stored)); err == nil || c != (WAFRuntimeConfig{}) {
			t.Errorf("%s: %+v %v, want an error", stored, c, err)
		}
	}
}

// What people changed counts before the config, and the config before the default.
func TestWith(t *testing.T) {
	config, err := load(t, `{"crs": {"mode": "detect", "paranoia_level": 3}, "local": {"disabled_rules": ["7"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	before := config
	changes, err := ParseWAFRuntimeConfig(json.RawMessage(`{"crs": {"inbound_anomaly_threshold": 9}, "local": {"state": "off"}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := config.With(changes)
	want := config
	want.CRS.InboundAnomalyThreshold, want.Crowdsec.Mode, want.Local.Mode = 9, rules.EnforcementDetect, rules.EnforcementOff
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(config, before) {
		t.Errorf("With changed the config: %+v", config)
	}
	if s := (WAFConfig{}).With(WAFRuntimeConfig{}); s.CRS.Mode != rules.EnforcementBlock || s.Crowdsec.Mode != rules.EnforcementDetect || s.Local.Mode != rules.EnforcementBlock {
		t.Errorf("modes nobody set: %+v", s)
	}
}

package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/config"
)

func effective(t *testing.T, base BehaviourConfig, stored string, limits ...config.RateLimit) (BehaviourConfig, error) {
	t.Helper()
	change, err := ReadRuntimeConfig(json.RawMessage(stored), limits)
	if err != nil {
		return BehaviourConfig{}, err
	}
	return base.WithChanges(change)
}

// The config wins field by field, and a change counts for what the config leaves out.
func TestConfigWinsOverChange(t *testing.T) {
	base := parsed(t, `{"presets": ["wordpress"], "preset_limit_modes": {"preset-a": "off", "preset-b": "off"},
		"scenarios": {"path_probing": {"mode": "detect", "count": 7, "window": "1m"}},
		"rate_limits": [{"route": "/a", "limit": 5, "window": "1m"}], "distributed": {"detectors": {"route_wave": {"count": 50}}}}`)
	before, _ := json.Marshal(base)
	s, err := effective(t, base, `{"preset_limit_modes": {"preset-b": "block", "preset-c": "block"},
		"scenarios": {"path_probing": {"mode": "block", "thresholds": {"count": 9, "slow_count": 40}}, "waf_repeat": {"mode": "block"}, "aggressive_crawl": {"mode": "block"}},
		"distributed": {"detectors": {"route_wave": {"mode": "block"}, "shape_wave": {"thresholds": {"factor": 3}}}}}`,
		config.RateLimit{ID: "form", Route: "/form", Limit: 3, Window: config.PeriodOf(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"preset-a": "off", "preset-b": "off", "preset-c": "block"}; !reflect.DeepEqual(s.PresetLimitModes, want) {
		t.Errorf("preset limits: %v", s.PresetLimitModes)
	}
	if want := (ScenarioConfig{Mode: "detect", Count: 7, Window: caddy.Duration(time.Minute), SlowCount: 40}); s.Scenarios.PathProbing != want {
		t.Errorf("path_probing: %+v", s.Scenarios.PathProbing)
	}
	if s.Scenarios.WAFRepeat.Mode != "block" || s.Scenarios.AggressiveCrawl.Mode != "block" {
		t.Errorf("scenarios: %+v", s.Scenarios)
	}
	if d := s.Distributed.Detectors; d.RouteWave.Mode != "block" || d.RouteWave.Count != 50 || d.ShapeWave.Mode != "detect" || d.ShapeWave.Factor != 3 {
		t.Errorf("detectors: %+v", d)
	}
	if len(s.RateLimits) != 2 || s.RateLimits[0].ID != "config-1" || s.RateLimits[1].ID != "form" || s.RateLimits[1].Burst != 3 || s.RateLimits[1].Mode != "detect" {
		t.Errorf("rate limits: %+v", s.RateLimits)
	}
	if after, _ := json.Marshal(base); string(after) != string(before) {
		t.Errorf("the settings of the config changed: %s", after)
	}
}

// A request for another value than one of the config is refused, and one for the same is not.
func TestAsksForFixed(t *testing.T) {
	base := parsed(t, `{"preset_limit_modes": {"preset-a": "off"}, "scenarios": {"path_probing": {"mode": "detect", "count": 7}},
		"distributed": {"detectors": {"route_wave": {"factor": 4}}}}`)
	for name, c := range map[string]struct {
		modes, presets map[string]string
		scenario       config.Thresholds
		detector       config.DetectorThresholds
		refused        bool
	}{
		"nothing":                    {},
		"another mode":               {modes: map[string]string{"path_probing": "block"}, refused: true},
		"the same mode":              {modes: map[string]string{"path_probing": "detect"}},
		"a mode the config leaves":   {modes: map[string]string{"waf_repeat": "off", "route_wave": "block"}},
		"another threshold":          {scenario: config.Thresholds{Count: 8}, refused: true},
		"the same threshold":         {scenario: config.Thresholds{Count: 7, WindowS: 90}},
		"another detector threshold": {detector: config.DetectorThresholds{Factor: 5}, refused: true},
		"a free detector threshold":  {detector: config.DetectorThresholds{Count: 50}},
		"another preset limit":       {presets: map[string]string{"preset-a": "block"}, refused: true},
		"a free preset limit":        {presets: map[string]string{"preset-b": "block"}},
	} {
		if got := base.AsksForFixed(c.modes, c.presets, map[string]config.Thresholds{"path_probing": c.scenario}, map[string]config.DetectorThresholds{"route_wave": c.detector}); got != c.refused {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestNoChange(t *testing.T) {
	base := parsed(t, `{"preset_limits_mode": "off"}`)
	if s, err := effective(t, base, ""); err != nil || !reflect.DeepEqual(s, base) {
		t.Errorf("%+v %v", s, err)
	}
}

func TestChangeRefused(t *testing.T) {
	form := config.RateLimit{ID: "form", Route: "/form", Limit: 3, Window: config.PeriodOf(time.Hour)}
	base := parsed(t, `{"rate_limits": [{"id": "form", "route": "/a", "limit": 5, "window": "1m"}]}`)
	for _, c := range []struct {
		stored string
		limits []config.RateLimit
		key    string
	}{
		{`[]`, nil, "behaviour"},
		{`{"no_such_key": 1}`, nil, "no_such_key"},
		{`{"preset_limit_modes": {"preset-a": "ban"}}`, nil, "behaviour.preset_limit preset-a"},
		{`{"scenarios": {"port_scan": {}}}`, nil, "port_scan"},
		{`{"scenarios": {"path_probing": {"mode": "ban"}}}`, nil, "behaviour.scenario path_probing.mode"},
		{`{"scenarios": {"path_probing": {"mode": ""}}}`, nil, "behaviour.scenario path_probing.mode"},
		{`{"scenarios": {"path_probing": {"thresholds": {"count": 0}}}}`, nil, "behaviour.scenario path_probing"},
		{`{"scenarios": {"path_probing": {"thresholds": {"count": 1}}}}`, nil, ".count"},
		{`{"distributed": {"detectors": {"wave": {}}}}`, nil, "wave"},
		{`{"distributed": {"detectors": {"route_wave": {"mode": "respond"}}}}`, nil, "route_wave.mode"},
		{`{"distributed": {"detectors": {"route_wave": {"thresholds": {"factor": 0}}}}}`, nil, "route_wave"},
		{`{"distributed": {"detectors": {"route_wave": {"thresholds": {"count": 2}}}}}`, nil, ".count"},
		{`{"distributed": {"learning_days": 20}}`, nil, "learning_days"},
		{``, []config.RateLimit{form}, `duplicate rate limit id "form"`},
		{``, []config.RateLimit{{ID: "all", Route: "/**", Limit: 3, Window: config.PeriodOf(time.Hour)}}, "confirm_website_wide"},
	} {
		if _, err := effective(t, base, c.stored, c.limits...); err == nil || !strings.Contains(err.Error(), c.key) {
			t.Errorf("%s %v: %v, want an error that names %s", c.stored, c.limits, err, c.key)
		}
	}
}

package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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
		"scenarios": {"path_probing": {"mode": "observe", "thresholds": {"count": 7, "window_s": 60}}, "waf_repeat": {"mode": "challenge"}, "login_bruteforce": {"mode": "challenge"}},
		"rate_limits": [{"route": "/a", "limit": 5, "per": "1m"}], "distributed": {"detectors": {"route_wave": {"thresholds": {"count": 50}}}}}`)
	before, _ := json.Marshal(base)
	s, err := effective(t, base, `{"preset_limit_modes": {"preset-b": "block", "preset-c": "block"},
		"scenarios": {"path_probing": {"mode": "block", "thresholds": {"count": 9, "slow_count": 40}}, "waf_repeat": {"mode": "block"}, "aggressive_crawl": {"mode": "block"}},
		"distributed": {"detectors": {"route_wave": {"mode": "respond"}, "shape_wave": {"thresholds": {"factor": 3}}}}}`,
		config.RateLimit{ID: "form", Route: "/form", Limit: 3, Per: config.PeriodOf(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"preset-a": "off", "preset-b": "off", "preset-c": "block"}; !reflect.DeepEqual(s.PresetLimitModes, want) {
		t.Errorf("preset limits: %v", s.PresetLimitModes)
	}
	if want := (config.Scenario{Mode: "observe", Thresholds: config.Thresholds{Count: 7, WindowS: 60, SlowCount: 40}}); s.Scenarios.PathProbing != want {
		t.Errorf("path_probing: %+v", s.Scenarios.PathProbing)
	}
	if s.Scenarios.WAFRepeat.Mode != "observe" || s.Scenarios.AggressiveCrawl.Mode != "block" || !slices.Equal(s.ObservedInsteadOfChallenge, []string{config.ScenarioLoginBruteforce, config.ScenarioWAFRepeat}) {
		t.Errorf("waf_repeat %s, observed instead of challenge %v", s.Scenarios.WAFRepeat.Mode, s.ObservedInsteadOfChallenge)
	}
	if d := s.Distributed.Detectors; d.RouteWave.Mode != "respond" || d.RouteWave.Thresholds.Count != 50 || d.ShapeWave.Mode != "observe" || d.ShapeWave.Thresholds.Factor != 3 {
		t.Errorf("detectors: %+v", d)
	}
	if len(s.RateLimits) != 2 || s.RateLimits[0].ID != "config-1" || s.RateLimits[1].ID != "form" || s.RateLimits[1].Burst != 3 || s.RateLimits[1].Mode != "observe" {
		t.Errorf("rate limits: %+v", s.RateLimits)
	}
	if after, _ := json.Marshal(base); string(after) != string(before) {
		t.Errorf("the settings of the config changed: %s", after)
	}
}

// A request for another value than one of the config is refused, and one for the same is not.
func TestAsksForFixed(t *testing.T) {
	base := parsed(t, `{"preset_limit_modes": {"preset-a": "off"}, "scenarios": {"path_probing": {"mode": "observe", "thresholds": {"count": 7}}},
		"distributed": {"detectors": {"route_wave": {"thresholds": {"factor": 4}}}}}`)
	for name, c := range map[string]struct {
		modes, presets map[string]string
		scenario       config.Thresholds
		detector       config.DetectorThresholds
		refused        bool
	}{
		"nothing":                    {},
		"another mode":               {modes: map[string]string{"path_probing": "block"}, refused: true},
		"the same mode":              {modes: map[string]string{"path_probing": "observe"}},
		"a mode the config leaves":   {modes: map[string]string{"waf_repeat": "off", "route_wave": "respond"}},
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
	base := parsed(t, `{"preset_limits": "off"}`)
	if s, err := effective(t, base, ""); err != nil || !reflect.DeepEqual(s, base) {
		t.Errorf("%+v %v", s, err)
	}
}

// A stored mode challenge comes from an old version and observes, as in the config.
func TestStoredChallengeObserves(t *testing.T) {
	s, err := effective(t, parsed(t, `{}`), `{"scenarios": {"path_probing": {"mode": "challenge"}}}`)
	if err != nil || s.Scenarios.PathProbing.Mode != "observe" || !slices.Equal(s.ObservedInsteadOfChallenge, []string{config.ScenarioPathProbing}) {
		t.Errorf("%+v %v", s, err)
	}
}

func TestChangeRefused(t *testing.T) {
	form := config.RateLimit{ID: "form", Route: "/form", Limit: 3, Per: config.PeriodOf(time.Hour)}
	base := parsed(t, `{"rate_limits": [{"id": "form", "route": "/a", "limit": 5, "per": "1m"}]}`)
	for _, c := range []struct {
		stored string
		limits []config.RateLimit
		key    string
	}{
		{`[]`, nil, "behaviour"},
		{`{"no_such_key": 1}`, nil, "no_such_key"},
		{`{"preset_limit_modes": {"preset-a": "ban"}}`, nil, "behaviour.preset_limit_modes.preset-a"},
		{`{"scenarios": {"port_scan": {}}}`, nil, "port_scan"},
		{`{"scenarios": {"path_probing": {"mode": "ban"}}}`, nil, "behaviour.scenarios.path_probing.mode"},
		{`{"scenarios": {"path_probing": {"mode": ""}}}`, nil, "behaviour.scenarios.path_probing.mode"},
		{`{"scenarios": {"path_probing": {"thresholds": {"count": 0}}}}`, nil, "behaviour.scenarios.path_probing.thresholds"},
		{`{"scenarios": {"path_probing": {"thresholds": {"count": 1}}}}`, nil, "thresholds.count"},
		{`{"distributed": {"detectors": {"wave": {}}}}`, nil, "wave"},
		{`{"distributed": {"detectors": {"route_wave": {"mode": "block"}}}}`, nil, "route_wave.mode"},
		{`{"distributed": {"detectors": {"route_wave": {"thresholds": {"factor": 0}}}}}`, nil, "route_wave.thresholds"},
		{`{"distributed": {"detectors": {"route_wave": {"thresholds": {"count": 2}}}}}`, nil, "thresholds.count"},
		{`{"distributed": {"learning_days": 20}}`, nil, "learning_days"},
		{``, []config.RateLimit{form}, `duplicate rate limit id "form"`},
		{``, []config.RateLimit{{ID: "all", Route: "/**", Limit: 3, Per: config.PeriodOf(time.Hour)}}, "confirm_site_wide"},
	} {
		if _, err := effective(t, base, c.stored, c.limits...); err == nil || !strings.Contains(err.Error(), c.key) {
			t.Errorf("%s %v: %v, want an error that names %s", c.stored, c.limits, err, c.key)
		}
	}
}

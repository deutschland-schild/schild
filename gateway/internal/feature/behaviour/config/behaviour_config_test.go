package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
)

// parse reads settings as Caddy does: unknown keys refused, then the defaults, then the check.
func parse(raw string) (BehaviourConfig, error) {
	var c BehaviourConfig
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	c.SetDefaults()
	return c, c.Check()
}

func parsed(t *testing.T, raw string) BehaviourConfig {
	t.Helper()
	c, err := parse(raw)
	if err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return c
}

func TestDefaults(t *testing.T) {
	c := parsed(t, `{}`)
	if !slices.Equal(c.Presets, config.BehaviourPresets) || c.PresetLimits != "" || len(c.RateLimits) != 0 {
		t.Errorf("defaults: %+v", c)
	}
	for _, id := range config.ScenarioIDs {
		if got := *c.Scenarios.Get(id); got.Mode != config.ScenarioRecommended[id] || got.Thresholds != (config.Thresholds{}) {
			t.Errorf("%s: %+v", id, got)
		}
	}
	d := c.Distributed
	want := ResponsesConfig{RouteTighten: config.RouteTighten{Minutes: 20, MaxMinutes: 120, LimitPerMinute: 10}, AccountSlowdown: config.AccountSlowdown{StartS: 5, MaxS: 60}}
	if d.LearningDays != 14 || d.Responses != want {
		t.Errorf("defaults of the detectors of distributed attacks: %+v", d)
	}
	for _, id := range config.DetectorIDs {
		if got := d.Detectors.Get(id).Mode; got != config.DistributedObserve {
			t.Errorf("%s: %s", id, got)
		}
	}
	again := c
	again.SetDefaults()
	if !reflect.DeepEqual(again, c) {
		t.Error("a second SetDefaults changed the settings")
	}
	// The presets of the contract are shared by the whole process.
	c.Presets[0] = "changed"
	if config.BehaviourPresets[0] == "changed" {
		t.Error("the default is not a copy")
	}
}

func TestDefaultsOfARateLimit(t *testing.T) {
	c := parsed(t, `{"rate_limits": [{"route": "/a", "limit": 5, "per": "1m"}, {"id": "b", "route": "/b", "limit": 5, "per": "1m", "burst": 9, "mode": "block"}]}`)
	a, b := c.RateLimits[0], c.RateLimits[1]
	if a.ID != "config-1" || a.Mode != config.BehaviourObserve || a.Burst != 5 || b.ID != "b" || b.Mode != config.BehaviourBlock || b.Burst != 9 {
		t.Errorf("%+v", c.RateLimits)
	}
}

// The mode challenge was never built. It observes, and the log says so.
func TestChallengeObserves(t *testing.T) {
	c := parsed(t, `{"scenarios": {"path_probing": {"mode": "challenge"}, "waf_repeat": {"mode": "block"}}}`)
	if c.Scenarios.PathProbing.Mode != config.BehaviourObserve || !slices.Equal(c.ObservedInsteadOfChallenge, []string{config.ScenarioPathProbing}) {
		t.Errorf("%+v, said %v", c.Scenarios, c.ObservedInsteadOfChallenge)
	}
}

const limit = `{"id": "x", "route": "/x", "limit": 5, "per": "1m"`

func TestAccepted(t *testing.T) {
	for _, raw := range []string{
		`{"presets": ["wordpress"], "preset_limits": "off", "preset_limit_modes": {"preset-wordpress-login": "block", "preset-not-shipped": "off"}}`,
		`{"scenarios": {"login_bruteforce": {"thresholds": {"count": 2, "window_s": 1, "slow_count": 100000, "slow_window_s": 86400}}, "aggressive_crawl": {"thresholds": {"count": 10, "window_s": 3600, "baseline_factor": 2.5}}}}`,
		`{"rate_limits": [{"route": "/**", "limit": 100000, "per": "24h", "confirm_site_wide": true}, {"route": "/", "limit": 1, "per": "59s"}]}`,
		`{"rate_limits": [` + limit + `, "label": "` + strings.Repeat("ü", 64) + `", "methods": ["GET", "OPTIONS"], "site": "shop.example"}]}`,
		`{"distributed": {"learning_days": 365, "routes": ["/login"], "detectors": {"route_wave": {"mode": "respond", "thresholds": {"count": 3, "window_s": 3600, "factor": 2}}},
			"responses": {"route_tighten": {"minutes": 1, "max_minutes": 1, "limit_per_minute": 10000}, "account_slowdown": {"start_s": 60, "max_s": 300}}, "fingerprint": {"ja4_header": "X-JA4"}}}`,
	} {
		parsed(t, raw)
	}
}

// Each error names the key, so an operator finds it.
func TestRefused(t *testing.T) {
	limits := func(more string) string { return `{"rate_limits": [` + limit + more + `}]}` }
	scenario := func(id, thresholds string) string {
		return `{"scenarios": {"` + id + `": {"thresholds": {` + thresholds + `}}}}`
	}
	detector := func(thresholds string) string {
		return `{"distributed": {"detectors": {"route_wave": {"thresholds": {` + thresholds + `}}}}}`
	}
	responses := func(r string) string { return `{"distributed": {"responses": {` + r + `}}}` }
	many := func(n int, item func(i int) string) string {
		items := make([]string, n)
		for i := range items {
			items[i] = item(i)
		}
		return strings.Join(items, ",")
	}
	number := func(i int) string { return strings.Repeat("a", i%50+1) + strings.Repeat("b", i/50) }
	for _, c := range []struct{ raw, key string }{
		{`{"presets": []}`, "behaviour.presets"},
		{`{"presets": ["wordpress", "wordpress"]}`, "behaviour.presets"},
		{`{"presets": ["magento"]}`, "behaviour.presets"},
		{`{"preset_limits": "challenge"}`, "behaviour.preset_limits"},
		{`{"preset_limit_modes": {"search": "block"}}`, "behaviour.preset_limit_modes"},
		{`{"preset_limit_modes": {"preset-wordpress-login": "challenge"}}`, "behaviour.preset_limit_modes.preset-wordpress-login"},
		{`{"preset_limit_modes": {"preset-` + strings.Repeat("a", 57) + `": "off"}}`, "behaviour.preset_limit_modes"},
		{`{"preset_limit_modes": {` + many(129, func(i int) string { return `"preset-` + number(i) + `": "off"` }) + `}}`, "more than 128"},
		{`{"scenarios": {"port_scan": {"mode": "off"}}}`, "port_scan"},
		{`{"scenarios": {"path_probing": {"mode": "ban"}}}`, "behaviour.scenarios.path_probing.mode"},
		{scenario("login_bruteforce", `"count": 1`), "behaviour.scenarios.login_bruteforce.thresholds.count"},
		{scenario("login_bruteforce", `"count": 100001`), "thresholds.count"},
		{scenario("login_bruteforce", `"window_s": 86401`), "thresholds.window_s"},
		{scenario("login_bruteforce", `"slow_count": 1`), "thresholds.slow_count"},
		{scenario("login_bruteforce", `"slow_window_s": 59`), "thresholds.slow_window_s"},
		{scenario("login_bruteforce", `"baseline_factor": 5`), "thresholds.baseline_factor"},
		{scenario("aggressive_crawl", `"count": 9`), "behaviour.scenarios.aggressive_crawl.thresholds.count"},
		{scenario("aggressive_crawl", `"window_s": 3601`), "thresholds.window_s"},
		{scenario("aggressive_crawl", `"baseline_factor": 1`), "thresholds.baseline_factor"},
		{scenario("aggressive_crawl", `"slow_window_s": 600`), "thresholds.slow_count"},
		{limits(`, "id": "Not An Id"`), "behaviour.rate_limits"},
		{limits(`, "label": "` + strings.Repeat("a", 65) + `"`), "label"},
		{limits(`, "route": "x"`), "route"},
		{limits(`, "route": "/a b"`), "route"},
		{limits(`, "route": "/**"`), "applies to the whole site without confirm_site_wide"},
		{limits(`, "route": "/*", "confirm_site_wide": false`), "applies to the whole site without confirm_site_wide"},
		{limits(`, "methods": []`), "methods"},
		{limits(`, "methods": ["GET", "GET"]`), "methods"},
		{limits(`, "methods": ["TRACE"]`), "methods"},
		{limits(`, "limit": 0`), "limit"},
		{limits(`, "limit": 100001`), "limit"},
		{limits(`, "burst": 100001`), "burst"},
		{limits(`, "burst": -1`), "burst"},
		{limits(`, "per": "25h"`), "per"},
		{limits(`, "per": ""`), "per"},
		{limits(`, "mode": "challenge"`), "mode"},
		{limits(`, "site": "a b"`), "site"},
		{limits(`, "site": "` + strings.Repeat("a.", 127) + `"`), "site"},
		{`{"rate_limits": [` + limit + `}, ` + limit + `}]}`, `duplicate rate limit id "x"`},
		{`{"rate_limits": [` + many(257, func(int) string { return `{"route": "/x", "limit": 1, "per": "1m"}` }) + `]}`, "more than 256"},
		{`{"distributed": {"learning_days": 13}}`, "behaviour.distributed.learning_days"},
		{`{"distributed": {"learning_days": 366}}`, "behaviour.distributed.learning_days"},
		{`{"distributed": {"routes": ["login"]}}`, "behaviour.distributed.routes"},
		{`{"distributed": {"routes": ["/a", "/a"]}}`, "behaviour.distributed.routes"},
		{`{"distributed": {"routes": [` + many(65, func(i int) string { return `"/` + number(i) + `"` }) + `]}}`, "more than 64"},
		{`{"distributed": {"detectors": {"route_wave": {"mode": "block"}}}}`, "behaviour.distributed.detectors.route_wave.mode"},
		{`{"distributed": {"detectors": {"wave": {"mode": "observe"}}}}`, "wave"},
		{detector(`"count": 2`), "behaviour.distributed.detectors.route_wave.thresholds.count"},
		{detector(`"window_s": 29`), "thresholds.window_s"},
		{detector(`"window_s": 3601`), "thresholds.window_s"},
		{detector(`"factor": 1.5`), "thresholds.factor"},
		{responses(`"route_tighten": {"minutes": 121}`), "route_tighten.minutes"},
		{responses(`"route_tighten": {"max_minutes": 121}`), "route_tighten.max_minutes"},
		{responses(`"route_tighten": {"limit_per_minute": 10001}`), "route_tighten.limit_per_minute"},
		{responses(`"route_tighten": {"minutes": 30, "max_minutes": 20}`), "route_tighten.minutes"},
		{responses(`"account_slowdown": {"start_s": 61}`), "account_slowdown.start_s"},
		{responses(`"account_slowdown": {"max_s": 301}`), "account_slowdown.max_s"},
		{responses(`"account_slowdown": {"max_s": 4}`), "account_slowdown.max_s"},
		{responses(`"account_slowdown": {"start_s": 30, "max_s": 20}`), "account_slowdown.start_s"},
		{responses(`"address_ban": {"minutes": 5}`), "address_ban"},
		{`{"distributed": {"fingerprint": {"ja4_header": "X JA4"}}}`, "behaviour.distributed.fingerprint.ja4_header"},
		{`{"distributed": {"wave_hint": true}}`, "wave_hint"},
		{`{"no_such_key": 1}`, "no_such_key"},
	} {
		if _, err := parse(c.raw); err == nil || !strings.Contains(err.Error(), c.key) {
			t.Errorf("%.200s: %v, want an error that names %s", c.raw, err, c.key)
		}
	}
}

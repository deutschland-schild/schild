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
	if !slices.Equal(c.Presets, config.BehaviourPresets) || c.PresetLimitsMode != "" || len(c.RateLimits) != 0 {
		t.Errorf("defaults: %+v", c)
	}
	for _, id := range config.ScenarioIDs {
		if got := *c.Scenarios.Get(id); got.Mode != config.ScenarioRecommended[id] || got.Thresholds() != (config.Thresholds{}) {
			t.Errorf("%s: %+v", id, got)
		}
	}
	d := c.Distributed
	if text(d.Learning) != "14d" || d.RouteTighten.RouteTighten() != (config.RouteTighten{Minutes: 20, MaxMinutes: 120, LimitPerMinute: 10}) || d.AccountSlowdown.AccountSlowdown() != (config.AccountSlowdown{StartS: 5, MaxS: 60}) {
		t.Errorf("defaults of the detectors of distributed attacks: %+v", d)
	}
	for _, id := range config.DetectorIDs {
		if got := d.Detectors.Get(id).Mode; got != config.BehaviourDetect {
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
	c := parsed(t, `{"rate_limits": [{"route": "/a", "limit": 5, "window": "1m"}, {"id": "b", "route": "/b", "limit": 5, "window": "1m", "burst": 9, "mode": "block"}]}`)
	a, b := c.RateLimits[0], c.RateLimits[1]
	if a.ID != "config-1" || a.Mode != config.BehaviourDetect || a.Burst != 5 || b.ID != "b" || b.Mode != config.BehaviourBlock || b.Burst != 9 {
		t.Errorf("%+v", c.RateLimits)
	}
}

const limit = `{"id": "x", "route": "/x", "limit": 5, "window": "1m"`

func TestAccepted(t *testing.T) {
	for _, raw := range []string{
		`{"presets": ["wordpress"], "preset_limits_mode": "off", "preset_limit_modes": {"preset-wordpress-login": "block", "preset-not-shipped": "off"}}`,
		`{"scenarios": {"login_bruteforce": {"count": 2, "window": "1s", "slow_count": 100000, "slow_window": "1d"}, "aggressive_crawl": {"count": 10, "window": "1h", "baseline_factor": 2.5}}}`,
		`{"rate_limits": [{"route": "/**", "limit": 100000, "window": "86400s", "confirm_website_wide": true}, {"route": "/", "limit": 1, "window": "1m30s"}]}`,
		`{"rate_limits": [` + limit + `, "label": "` + strings.Repeat("ü", 64) + `", "methods": ["GET", "OPTIONS"], "website": "shop.example"}]}`,
		`{"distributed": {"learning": "365d", "routes": ["/login"], "detectors": {"route_wave": {"mode": "block", "count": 3, "window": "60m", "factor": 2}},
			"route_tighten": {"duration": "1m", "max_duration": "1m", "limit_per_minute": 10000}, "account_slowdown": {"start": "1m", "max": "5m"}, "ja4_header": "X-JA4"}}`,
	} {
		parsed(t, raw)
	}
}

// Each error names the key, so an operator finds it.
func TestRefused(t *testing.T) {
	limits := func(more string) string { return `{"rate_limits": [` + limit + more + `}]}` }
	scenario := func(id, thresholds string) string {
		return `{"scenarios": {"` + id + `": {` + thresholds + `}}}`
	}
	detector := func(thresholds string) string {
		return `{"distributed": {"detectors": {"route_wave": {` + thresholds + `}}}}`
	}
	responses := func(r string) string { return `{"distributed": {` + r + `}}` }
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
		{`{"preset_limits_mode": "challenge"}`, "behaviour.preset_limits_mode"},
		{`{"preset_limit_modes": {"search": "block"}}`, "behaviour.preset_limit"},
		{`{"preset_limit_modes": {"preset-wordpress-login": "challenge"}}`, "behaviour.preset_limit preset-wordpress-login"},
		{`{"preset_limit_modes": {"preset-` + strings.Repeat("a", 57) + `": "off"}}`, "behaviour.preset_limit"},
		{`{"preset_limit_modes": {` + many(129, func(i int) string { return `"preset-` + number(i) + `": "off"` }) + `}}`, "more than 128"},
		{`{"scenarios": {"port_scan": {"mode": "off"}}}`, "port_scan"},
		{`{"scenarios": {"path_probing": {"mode": "ban"}}}`, "behaviour.scenario path_probing.mode"},
		{scenario("login_bruteforce", `"count": 1`), "behaviour.scenario login_bruteforce.count"},
		{scenario("login_bruteforce", `"count": 100001`), ".count"},
		{scenario("login_bruteforce", `"window": "86401s"`), "login_bruteforce.window"},
		{scenario("login_bruteforce", `"slow_count": 1`), ".slow_count"},
		{scenario("login_bruteforce", `"slow_window": "59s"`), "login_bruteforce.slow_window"},
		{scenario("login_bruteforce", `"baseline_factor": 5`), ".baseline_factor"},
		{scenario("aggressive_crawl", `"count": 9`), "behaviour.scenario aggressive_crawl.count"},
		{scenario("aggressive_crawl", `"window": "3601s"`), ".window"},
		{scenario("aggressive_crawl", `"baseline_factor": 1`), ".baseline_factor"},
		{scenario("aggressive_crawl", `"slow_window": "10m"`), ".slow_count"},
		{limits(`, "id": "Not An Id"`), "behaviour.rate_limit"},
		{limits(`, "label": "` + strings.Repeat("a", 65) + `"`), "label"},
		{limits(`, "route": "x"`), "route"},
		{limits(`, "route": "/a b"`), "route"},
		{limits(`, "route": "/**"`), "applies to the whole website without confirm_website_wide"},
		{limits(`, "route": "/*", "confirm_website_wide": false`), "applies to the whole website without confirm_website_wide"},
		{limits(`, "methods": []`), "methods"},
		{limits(`, "methods": ["GET", "GET"]`), "methods"},
		{limits(`, "methods": ["TRACE"]`), "methods"},
		{limits(`, "limit": 0`), "limit"},
		{limits(`, "limit": 100001`), "limit"},
		{limits(`, "burst": 100001`), "burst"},
		{limits(`, "burst": -1`), "burst"},
		{limits(`, "window": "25h"`), "window"},
		{limits(`, "window": "0"`), "window"},
		{limits(`, "window": "1500ms"`), "window"},
		{limits(`, "mode": "challenge"`), "mode"},
		{limits(`, "website": "a b"`), "website"},
		{limits(`, "website": "` + strings.Repeat("a.", 127) + `"`), "website"},
		{`{"rate_limits": [` + limit + `}, ` + limit + `}]}`, `duplicate rate limit id "x"`},
		{`{"rate_limits": [` + many(257, func(int) string { return `{"route": "/x", "limit": 1, "window": "1m"}` }) + `]}`, "more than 256"},
		{`{"distributed": {"learning": "13d"}}`, "behaviour.distributed.learning"},
		{`{"distributed": {"learning": "366d"}}`, "behaviour.distributed.learning"},
		{`{"distributed": {"routes": ["login"]}}`, "behaviour.distributed.routes"},
		{`{"distributed": {"routes": ["/a", "/a"]}}`, "behaviour.distributed.routes"},
		{`{"distributed": {"routes": [` + many(65, func(i int) string { return `"/` + number(i) + `"` }) + `]}}`, "more than 64"},
		{`{"distributed": {"detectors": {"route_wave": {"mode": "respond"}}}}`, "behaviour.distributed.detector route_wave.mode"},
		{`{"distributed": {"detectors": {"wave": {"mode": "detect"}}}}`, "wave"},
		{detector(`"count": 2`), "behaviour.distributed.detector route_wave.count"},
		{detector(`"window": "29s"`), "route_wave.window"},
		{detector(`"window": "3601s"`), ".window"},
		{detector(`"factor": 1.5`), ".factor"},
		{responses(`"route_tighten": {"duration": "121m"}`), "route_tighten.duration"},
		{responses(`"route_tighten": {"max_duration": "121m"}`), "route_tighten.max_duration"},
		{responses(`"route_tighten": {"limit_per_minute": 10001}`), "route_tighten.limit_per_minute"},
		{responses(`"route_tighten": {"duration": "30m", "max_duration": "20m"}`), "route_tighten.duration"},
		{responses(`"account_slowdown": {"start": "61s"}`), "account_slowdown.start"},
		{responses(`"account_slowdown": {"max": "301s"}`), "account_slowdown.max"},
		{responses(`"account_slowdown": {"max": "4s"}`), "account_slowdown.max"},
		{responses(`"account_slowdown": {"start": "30s", "max": "20s"}`), "account_slowdown.start"},
		{responses(`"address_ban": {"minutes": 5}`), "address_ban"},
		{`{"distributed": {"ja4_header": "X JA4"}}`, "behaviour.distributed.ja4_header"},
		{`{"distributed": {"wave_hint": true}}`, "wave_hint"},
		{`{"no_such_key": 1}`, "no_such_key"},
	} {
		if _, err := parse(c.raw); err == nil || !strings.Contains(err.Error(), c.key) {
			t.Errorf("%.200s: %v, want an error that names %s", c.raw, err, c.key)
		}
	}
}

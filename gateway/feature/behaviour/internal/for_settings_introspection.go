package internal

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// SettingsIntrospection has the modes and thresholds of the scenarios and detectors, the modes of
// the preset limits and the rate limits made in the dashboard. Those of the Caddyfile nobody can
// change.
func (m *BehaviourService) SettingsIntrospection() settings_introspection.SettingsIntrospection {
	m.runtime.mu.Lock()
	running, change := m.running(), m.runtime.change
	m.runtime.mu.Unlock()
	now := running.settings.Load()
	if now == nil { // not loaded yet
		now = &running.config
	}
	all := introspectedSettings{fixed: running.config.Fixed()}
	for _, id := range contractconfig.ScenarioIDs {
		s, c := now.Scenarios.Get(id), change.Scenarios[id]
		all.block, all.id = "behaviour.scenario."+id, id
		all.add("mode", "mode", s.Mode, c.Mode != nil)
		all.add("count", "count", number(s.Count), c.Thresholds.Count != nil)
		all.add("window", "window_s", length(time.Duration(s.Window)), c.Thresholds.WindowS != nil)
		all.add("slow_count", "slow_count", number(s.SlowCount), c.Thresholds.SlowCount != nil)
		all.add("slow_window", "slow_window_s", length(time.Duration(s.SlowWindow)), c.Thresholds.SlowWindowS != nil)
		all.add("baseline_factor", "baseline_factor", factor(s.BaselineFactor), c.Thresholds.BaselineFactor != nil)
	}
	for _, id := range contractconfig.DetectorIDs {
		d, c := now.Distributed.Detectors.Get(id), change.Distributed.Detectors[id]
		all.block, all.id = "behaviour.distributed.detector."+id, id
		all.add("mode", "mode", d.Mode, c.Mode != nil)
		all.add("count", "count", number(d.Count), c.Thresholds.Count != nil)
		all.add("window", "window_s", length(time.Duration(d.Window)), c.Thresholds.WindowS != nil)
		all.add("factor", "factor", factor(d.Factor), c.Thresholds.Factor != nil)
	}
	all.block, all.id = "behaviour.preset_limit", ""
	for _, id := range slices.Sorted(maps.Keys(change.PresetLimitModes)) {
		if _, inConfig := running.config.PresetLimitModes[id]; !inConfig {
			all.add(id, "", change.PresetLimitModes[id], true)
		}
	}
	for _, l := range now.RateLimits[len(running.config.RateLimits):] {
		all.addRateLimit(l)
	}
	return settings_introspection.SettingsIntrospection{Settings: all.settings}
}

// introspectedSettings collects the settings of one block after the other.
type introspectedSettings struct {
	fixed    config.FixedValues
	settings []settings_introspection.IntrospectedSetting
	// block is the path of the block, id the scenario or detector in it.
	block, id string
}

// add takes the name in the Caddyfile and that in fixed.
func (all *introspectedSettings) add(name, nameInFixed, value string, changed bool) {
	all.settings = append(all.settings, settings_introspection.IntrospectedSetting{Path: all.block + "." + name, Value: value,
		Changed: changed && !slices.Contains(all.fixed[all.id], nameInFixed)})
}

func (all *introspectedSettings) addRateLimit(l config.RateLimitConfig) {
	all.block, all.id = "behaviour.rate_limit."+l.ID, ""
	for _, s := range [][2]string{{"label", l.Label}, {"route", l.Route}, {"methods", strings.Join(l.Methods, " ")},
		{"limit", number(l.Limit)}, {"window", length(time.Duration(l.Window))}, {"burst", number(l.Burst)}, {"mode", l.Mode},
		{"website", l.Website}} {
		all.add(s[0], "", s[1], true)
	}
	if l.ConfirmWebsiteWide {
		all.add("confirm_website_wide", "", "on", true)
	}
}

// number, length and factor are a threshold as in the Caddyfile. One that is not set takes its
// built-in value, which is no setting: "".
func number(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func length(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return duration_settings.Text(d)
}

func factor(f float64) string {
	if f == 0 {
		return ""
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// Package config is what can be set for the behaviour rules: the JSON of the Caddy module
// schild.behaviour (BehaviourConfig), what people change while the gateway runs
// (BehaviourRuntimeConfig), and how both together give the settings in force. It imports
// nothing of the feature, so the module, the service and the engine can all use it.
package config

import (
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// BehaviourConfig is the scenarios over several requests, the rate limits per route and
// the detectors of distributed attacks. Everything is decided and kept on this gateway.
// In the Caddyfile it is the
// block behaviour of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.behaviour
//
// A change needs a reload.
type BehaviourConfig struct {
	// Presets are the applications behind this gateway, for their login routes and rate
	// limits. Not set: all.
	Presets []string `json:"presets"`
	// PresetLimits is one mode for every preset limit without an entry in
	// PresetLimitModes. Empty: each takes its recommended mode.
	PresetLimits string `json:"preset_limits,omitempty"`
	// PresetLimitModes is the mode per preset limit, by its id, e.g.
	// preset-wordpress-login. An id this version does not ship is ignored.
	PresetLimitModes map[string]string         `json:"preset_limit_modes,omitempty"`
	Scenarios        config.BehaviourScenarios `json:"scenarios"`
	RateLimits       []config.RateLimit        `json:"rate_limits"`
	Distributed      DistributedConfig         `json:"distributed"`
	// ObservedInsteadOfChallenge are the scenarios set to the old mode challenge, a
	// browser check that was never built. They observe.
	ObservedInsteadOfChallenge []string `json:"-"`
	// fixed is what the config sets itself, from before the defaults came in.
	fixed FixedValues
}

// DistributedConfig is about attacks from many addresses, answered per route or account,
// never per address.
type DistributedConfig struct {
	// LearningDays: a new installation only observes for this long.
	LearningDays int `json:"learning_days"`
	// Routes are watched in addition to the login routes of the presets.
	Routes      []string                    `json:"routes,omitempty"`
	Detectors   config.DistributedDetectors `json:"detectors"`
	Responses   ResponsesConfig             `json:"responses"`
	Fingerprint FingerprintConfig           `json:"fingerprint"`
}

// ResponsesConfig are the answers to a wave. Each ends by itself.
type ResponsesConfig struct {
	RouteTighten    config.RouteTighten    `json:"route_tighten"`
	AccountSlowdown config.AccountSlowdown `json:"account_slowdown"`
}

// FingerprintConfig names the header in which a trusted TLS terminator sends the JA4.
type FingerprintConfig struct {
	JA4Header string `json:"ja4_header,omitempty"`
}

// modeChallenge was a browser check that was never built.
const modeChallenge = "challenge"

// SetDefaults fills in what is not set. A second call changes nothing.
func (b *BehaviourConfig) SetDefaults() {
	if b.fixed == nil {
		b.fixed = b.fixedValues()
	}
	if b.Presets == nil {
		b.Presets = slices.Clone(config.BehaviourPresets)
	}
	for _, id := range config.ScenarioIDs {
		scenario := b.Scenarios.Get(id)
		if scenario.Mode == modeChallenge {
			b.ObservedInsteadOfChallenge = append(b.ObservedInsteadOfChallenge, id)
			scenario.Mode = config.BehaviourObserve
		}
		config_defaults.SetIfZero(&scenario.Mode, config.ScenarioRecommended[id])
	}
	d := &b.Distributed
	config_defaults.SetIfZero(&d.LearningDays, 14)
	for _, id := range config.DetectorIDs {
		config_defaults.SetIfZero(&d.Detectors.Get(id).Mode, config.DistributedObserve)
	}
	config_defaults.SetIfZero(&d.Responses.RouteTighten.Minutes, 20)
	config_defaults.SetIfZero(&d.Responses.RouteTighten.MaxMinutes, 120)
	config_defaults.SetIfZero(&d.Responses.RouteTighten.LimitPerMinute, 10)
	config_defaults.SetIfZero(&d.Responses.AccountSlowdown.StartS, 5)
	config_defaults.SetIfZero(&d.Responses.AccountSlowdown.MaxS, 60)
	for i := range b.RateLimits {
		l := &b.RateLimits[i]
		config_defaults.SetIfZero(&l.ID, "config-"+strconv.Itoa(i+1))
		config_defaults.SetIfZero(&l.Mode, config.BehaviourObserve)
		config_defaults.SetIfZero(&l.Burst, l.Limit)
	}
}

// Check refuses settings the engine cannot run with. Call it after SetDefaults.
func (b *BehaviourConfig) Check() error {
	if err := checkList("presets", b.Presets, config.BehaviourPresets); err != nil {
		return err
	}
	if b.PresetLimits != "" {
		if err := checkMode("preset_limits", b.PresetLimits, limitModes); err != nil {
			return err
		}
	}
	if err := checkPresetLimitModes(b.PresetLimitModes); err != nil {
		return err
	}
	for _, id := range config.ScenarioIDs {
		scenario := b.Scenarios.Get(id)
		if err := checkMode("scenarios."+id+".mode", scenario.Mode, limitModes); err != nil {
			return err
		}
		if err := checkThresholds(id, scenario.Thresholds); err != nil {
			return err
		}
	}
	if err := checkRateLimits(b.RateLimits); err != nil {
		return err
	}
	return b.Distributed.check()
}

func (d *DistributedConfig) check() error {
	tighten, slowdown := d.Responses.RouteTighten, d.Responses.AccountSlowdown
	if err := checkRanges([]numberInRange{
		{"distributed.learning_days", float64(d.LearningDays), 14, 365},
		{"distributed.responses.route_tighten.minutes", float64(tighten.Minutes), 1, 120},
		{"distributed.responses.route_tighten.max_minutes", float64(tighten.MaxMinutes), 1, 120},
		{"distributed.responses.route_tighten.limit_per_minute", float64(tighten.LimitPerMinute), 1, 10000},
		{"distributed.responses.account_slowdown.start_s", float64(slowdown.StartS), 1, 60},
		{"distributed.responses.account_slowdown.max_s", float64(slowdown.MaxS), 5, 300},
	}); err != nil {
		return err
	}
	if tighten.Minutes > tighten.MaxMinutes {
		return invalid("distributed.responses.route_tighten.minutes", "%d is above max_minutes, %d", tighten.Minutes, tighten.MaxMinutes)
	}
	if slowdown.StartS > slowdown.MaxS {
		return invalid("distributed.responses.account_slowdown.start_s", "%d is above max_s, %d", slowdown.StartS, slowdown.MaxS)
	}
	if len(d.Routes) > 64 {
		return invalid("distributed.routes", "more than 64")
	}
	for i, route := range d.Routes {
		if !routePattern.MatchString(route) || slices.Contains(d.Routes[:i], route) {
			return invalid("distributed.routes", "%q is twice in the list or no path that starts with /", route)
		}
	}
	for _, id := range config.DetectorIDs {
		detector := d.Detectors.Get(id)
		if err := checkMode("distributed.detectors."+id+".mode", detector.Mode, detectorModes); err != nil {
			return err
		}
		if err := checkDetectorThresholds(id, detector.Thresholds); err != nil {
			return err
		}
	}
	if h := d.Fingerprint.JA4Header; h != "" && !headerName.MatchString(h) {
		return invalid("distributed.fingerprint.ja4_header", "%q is no name of a header", h)
	}
	return nil
}

func checkRateLimits(limits []config.RateLimit) error {
	if len(limits) > 256 {
		return invalid("rate_limits", "more than 256")
	}
	ids := map[string]bool{}
	for _, l := range limits {
		if err := checkRateLimit(l); err != nil {
			return err
		}
		if ids[l.ID] {
			return contract.Errf(contract.CodeConfig, "behaviour.rate_limits: duplicate rate limit id %q", l.ID)
		}
		ids[l.ID] = true
	}
	return nil
}

func checkRateLimit(l config.RateLimit) error {
	key := "rate_limits " + l.ID
	if !limitID.MatchString(l.ID) {
		return invalid("rate_limits", "the id %q is not up to 63 lower case letters, digits and -", l.ID)
	}
	if utf8.RuneCountInString(l.Label) > 64 {
		return invalid(key, "the label is longer than 64 characters")
	}
	if !routePattern.MatchString(l.Route) {
		return invalid(key, "the route %q is no path that starts with /", l.Route)
	}
	if config.SiteWideRoute(l.Route) && !l.ConfirmSiteWide {
		return invalid(key, "applies to the whole site without confirm_site_wide")
	}
	if l.Methods != nil {
		if err := checkList(key+" methods", l.Methods, methods); err != nil {
			return err
		}
	}
	if err := checkRanges([]numberInRange{
		{key + " limit", float64(l.Limit), 1, 100000},
		{key + " burst", float64(l.Burst), 1, 100000},
	}); err != nil {
		return err
	}
	if !period.MatchString(l.Per) {
		return invalid(key, "per %q is not 1s to 59s, 1m to 59m or 1h to 24h", l.Per)
	}
	if l.Site != "" && (len(l.Site) > 253 || !hostName.MatchString(l.Site)) {
		return invalid(key, "the site %q is no host name", l.Site)
	}
	return checkMode(key+" mode", l.Mode, limitModes)
}

func checkPresetLimitModes(modes map[string]string) error {
	if len(modes) > 128 {
		return invalid("preset_limit_modes", "more than 128")
	}
	for id, mode := range modes {
		if !presetLimitID.MatchString(id) {
			return invalid("preset_limit_modes", "%q is no id of a preset limit, e.g. preset-wordpress-login", id)
		}
		if err := checkMode("preset_limit_modes."+id, mode, limitModes); err != nil {
			return err
		}
	}
	return nil
}

// checkThresholds checks those that are set: 0 stands for the default of the scenario.
func checkThresholds(id string, t config.Thresholds) error {
	key := "scenarios." + id + ".thresholds."
	if id == config.ScenarioAggressiveCrawl {
		if t.SlowCount != 0 || t.SlowWindowS != 0 {
			return invalid(key+"slow_count", "%s has no slow variant", id)
		}
		return checkRanges(onlySet(
			numberInRange{key + "count", float64(t.Count), 10, 100000},
			numberInRange{key + "window_s", float64(t.WindowS), 10, 3600},
			numberInRange{key + "baseline_factor", t.BaselineFactor, 2, 1000}))
	}
	if t.BaselineFactor != 0 {
		return invalid(key+"baseline_factor", "%s compares with no baseline", id)
	}
	return checkRanges(onlySet(
		numberInRange{key + "count", float64(t.Count), 2, 100000},
		numberInRange{key + "window_s", float64(t.WindowS), 1, 86400},
		numberInRange{key + "slow_count", float64(t.SlowCount), 2, 100000},
		numberInRange{key + "slow_window_s", float64(t.SlowWindowS), 60, 86400}))
}

// checkDetectorThresholds is checkThresholds for a detector.
func checkDetectorThresholds(id string, t config.DetectorThresholds) error {
	key := "distributed.detectors." + id + ".thresholds."
	return checkRanges(onlySet(
		numberInRange{key + "count", float64(t.Count), 3, 100000},
		numberInRange{key + "window_s", float64(t.WindowS), 30, 3600},
		numberInRange{key + "factor", t.Factor, 2, 1000}))
}

type numberInRange struct {
	key             string
	value, min, max float64
}

func onlySet(numbers ...numberInRange) []numberInRange {
	return slices.DeleteFunc(numbers, func(n numberInRange) bool { return n.value == 0 })
}

func checkRanges(numbers []numberInRange) error {
	for _, n := range numbers {
		if n.value < n.min || n.value > n.max {
			return invalid(n.key, "%v is not between %v and %v", n.value, n.min, n.max)
		}
	}
	return nil
}

func checkMode(key, mode string, allowed []string) error {
	if !slices.Contains(allowed, mode) {
		return invalid(key, "%q is none of %v", mode, allowed)
	}
	return nil
}

// checkList checks a list of names that has at least one, each once.
func checkList(key string, names, allowed []string) error {
	if len(names) == 0 {
		return invalid(key, "the list is empty")
	}
	for i, name := range names {
		if !slices.Contains(allowed, name) || slices.Contains(names[:i], name) {
			return invalid(key, "%q is twice in the list or none of %v", name, allowed)
		}
	}
	return nil
}

var (
	limitModes    = []string{config.BehaviourOff, config.BehaviourObserve, config.BehaviourBlock}
	detectorModes = []string{config.DistributedOff, config.DistributedObserve, config.DistributedRespond}
	methods       = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

	limitID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	presetLimitID = regexp.MustCompile(`^preset-[a-z0-9-]{1,56}$`)
	routePattern  = regexp.MustCompile(`^/[A-Za-z0-9._~!&'()+,;=:@%/*-]{0,255}$`)
	period        = regexp.MustCompile(`^(([1-9]|[1-5][0-9])[sm]|([1-9]|1[0-9]|2[0-4])h)$`)
	hostName      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$`)
	headerName    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "behaviour."+key+": "+format, args...)
}

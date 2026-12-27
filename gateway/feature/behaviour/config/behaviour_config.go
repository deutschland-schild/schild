// Package config is what can be set for the behaviour rules: the JSON of the Caddy module
// schild.behaviour (BehaviourConfig), what people change while the gateway runs
// (BehaviourRuntimeConfig), and how both together give the settings in force. It imports
// nothing of the feature, so the module, the service and the engine can all use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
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
	// PresetLimitsMode is one mode for every preset limit without an entry in
	// PresetLimitModes. Empty: each takes its recommended mode.
	PresetLimitsMode string `json:"preset_limits_mode,omitempty"`
	// PresetLimitModes is the mode per preset limit, by its id, e.g.
	// preset-wordpress-login. An id this version does not ship is ignored.
	PresetLimitModes map[string]string `json:"preset_limit_modes,omitempty" caddyfile:"each=preset_limit"`
	Scenarios        ScenariosConfig   `json:"scenarios" caddyfile:"each=scenario"`
	RateLimits       []RateLimitConfig `json:"rate_limits" caddyfile:"each=rate_limit"`
	Distributed      DistributedConfig `json:"distributed"`
	// fixed is what the config sets itself, from before the defaults came in.
	fixed FixedValues
}

// DistributedConfig is about attacks from many addresses, answered per route or account,
// never per address.
type DistributedConfig struct {
	// Learning: a new installation only detects for this long.
	Learning caddy.Duration `json:"learning"`
	// Routes are watched in addition to the login routes of the presets.
	Routes    []string        `json:"routes,omitempty"`
	Detectors DetectorsConfig `json:"detectors" caddyfile:"each=detector"`
	// RouteTighten and AccountSlowdown are the answers to a wave. Each ends by itself.
	RouteTighten    RouteTightenConfig    `json:"route_tighten"`
	AccountSlowdown AccountSlowdownConfig `json:"account_slowdown"`
	// JA4Header is the header in which a trusted TLS terminator sends the JA4.
	JA4Header string `json:"ja4_header,omitempty"`
}

// SetDefaults fills in what is not set. A second call changes nothing.
func (b *BehaviourConfig) SetDefaults() {
	if b.fixed == nil {
		b.fixed = b.fixedValues()
	}
	if b.Presets == nil {
		b.Presets = slices.Clone(config.BehaviourPresets)
	}
	for _, id := range config.ScenarioIDs {
		config_defaults.SetIfZero(&b.Scenarios.Get(id).Mode, config.ScenarioRecommended[id])
	}
	d := &b.Distributed
	config_defaults.SetIfZero(&d.Learning, caddy.Duration(14*duration_settings.Day))
	for _, id := range config.DetectorIDs {
		config_defaults.SetIfZero(&d.Detectors.Get(id).Mode, config.BehaviourDetect)
	}
	config_defaults.SetIfZero(&d.RouteTighten.Duration, caddy.Duration(20*time.Minute))
	config_defaults.SetIfZero(&d.RouteTighten.MaxDuration, caddy.Duration(2*time.Hour))
	config_defaults.SetIfZero(&d.RouteTighten.LimitPerMinute, 10)
	config_defaults.SetIfZero(&d.AccountSlowdown.Start, caddy.Duration(5*time.Second))
	config_defaults.SetIfZero(&d.AccountSlowdown.Max, caddy.Duration(time.Minute))
	for i := range b.RateLimits {
		l := &b.RateLimits[i]
		config_defaults.SetIfZero(&l.ID, "config-"+strconv.Itoa(i+1))
		config_defaults.SetIfZero(&l.Mode, config.BehaviourDetect)
		config_defaults.SetIfZero(&l.Burst, l.Limit)
	}
}

// Check refuses settings the engine cannot run with. Call it after SetDefaults.
func (b *BehaviourConfig) Check() error {
	if err := checkList("presets", b.Presets, config.BehaviourPresets); err != nil {
		return err
	}
	if b.PresetLimitsMode != "" {
		if err := checkMode("preset_limits_mode", b.PresetLimitsMode); err != nil {
			return err
		}
	}
	if err := checkPresetLimitModes(b.PresetLimitModes); err != nil {
		return err
	}
	for _, id := range config.ScenarioIDs {
		scenario := b.Scenarios.Get(id)
		if err := checkMode("scenario "+id+".mode", scenario.Mode); err != nil {
			return err
		}
		if err := scenario.checkThresholds(id); err != nil {
			return err
		}
	}
	if err := checkRateLimits(b.RateLimits); err != nil {
		return err
	}
	return b.Distributed.check()
}

func (d *DistributedConfig) check() error {
	tighten, slowdown := d.RouteTighten, d.AccountSlowdown
	if err := cmp.Or(
		checkLength("distributed.learning", d.Learning, duration_settings.Day, 14*duration_settings.Day, 365*duration_settings.Day),
		checkLength("distributed.route_tighten.duration", tighten.Duration, time.Minute, time.Minute, 2*time.Hour),
		checkLength("distributed.route_tighten.max_duration", tighten.MaxDuration, time.Minute, time.Minute, 2*time.Hour),
		checkNumber("distributed.route_tighten.limit_per_minute", tighten.LimitPerMinute, 1, 10000),
		checkLength("distributed.account_slowdown.start", slowdown.Start, time.Second, time.Second, time.Minute),
		checkLength("distributed.account_slowdown.max", slowdown.Max, time.Second, 5*time.Second, 5*time.Minute),
	); err != nil {
		return err
	}
	if tighten.Duration > tighten.MaxDuration {
		return invalid("distributed.route_tighten.duration", "%s is above max_duration, %s", text(tighten.Duration), text(tighten.MaxDuration))
	}
	if slowdown.Start > slowdown.Max {
		return invalid("distributed.account_slowdown.start", "%s is above max, %s", text(slowdown.Start), text(slowdown.Max))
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
		if err := checkMode("distributed.detector "+id+".mode", detector.Mode); err != nil {
			return err
		}
		if err := detector.checkThresholds(id); err != nil {
			return err
		}
	}
	if h := d.JA4Header; h != "" && !headerName.MatchString(h) {
		return invalid("distributed.ja4_header", "%q is no name of a header", h)
	}
	return nil
}

func checkRateLimits(limits []RateLimitConfig) error {
	if len(limits) > 256 {
		return invalid("rate_limit", "more than 256")
	}
	ids := map[string]bool{}
	for _, l := range limits {
		if err := l.check(); err != nil {
			return err
		}
		if ids[l.ID] {
			return contract.Errf(contract.CodeConfig, "behaviour.rate_limit: duplicate rate limit id %q", l.ID)
		}
		ids[l.ID] = true
	}
	return nil
}

func (l RateLimitConfig) check() error {
	key := "rate_limit " + l.ID
	if !limitID.MatchString(l.ID) {
		return invalid("rate_limit", "the id %q is not up to 63 lower case letters, digits and -", l.ID)
	}
	if utf8.RuneCountInString(l.Label) > 64 {
		return invalid(key, "the label is longer than 64 characters")
	}
	if !routePattern.MatchString(l.Route) {
		return invalid(key, "the route %q is no path that starts with /", l.Route)
	}
	if config.WebsiteWideRoute(l.Route) && !l.ConfirmWebsiteWide {
		return invalid(key, "applies to the whole website without confirm_website_wide")
	}
	if l.Methods != nil {
		if err := checkList(key+".methods", l.Methods, methods); err != nil {
			return err
		}
	}
	if err := cmp.Or(checkNumber(key+".limit", l.Limit, 1, 100000), checkNumber(key+".burst", l.Burst, 1, 100000)); err != nil {
		return err
	}
	if err := l.RateLimit().Window.Check(); err != nil {
		return invalid(key, "%v", err)
	}
	if l.Website != "" && (len(l.Website) > 253 || !hostName.MatchString(l.Website)) {
		return invalid(key, "the website %q is no host name", l.Website)
	}
	return checkMode(key+".mode", l.Mode)
}

func checkPresetLimitModes(modes map[string]string) error {
	if len(modes) > 128 {
		return invalid("preset_limit", "more than 128")
	}
	for id, mode := range modes {
		if !presetLimitID.MatchString(id) {
			return invalid("preset_limit", "%q is no id of a preset limit, e.g. preset-wordpress-login", id)
		}
		if err := checkMode("preset_limit "+id, mode); err != nil {
			return err
		}
	}
	return nil
}

// checkThresholds checks those that are set: 0 stands for the default of the scenario.
func (s ScenarioConfig) checkThresholds(id string) error {
	key := "scenario " + id + "."
	if id == config.ScenarioAggressiveCrawl {
		if s.SlowCount != 0 || s.SlowWindow != 0 {
			return invalid(key+"slow_count", "%s has no slow variant", id)
		}
		return cmp.Or(
			ifSetNumber(key+"count", s.Count, 10, 100000),
			ifSetLength(key+"window", s.Window, 10*time.Second, time.Hour),
			ifSetNumber(key+"baseline_factor", s.BaselineFactor, 2, 1000))
	}
	if s.BaselineFactor != 0 {
		return invalid(key+"baseline_factor", "%s compares with no baseline", id)
	}
	return cmp.Or(
		ifSetNumber(key+"count", s.Count, 2, 100000),
		ifSetLength(key+"window", s.Window, time.Second, duration_settings.Day),
		ifSetNumber(key+"slow_count", s.SlowCount, 2, 100000),
		ifSetLength(key+"slow_window", s.SlowWindow, time.Minute, duration_settings.Day))
}

func (d DetectorConfig) checkThresholds(id string) error {
	key := "distributed.detector " + id + "."
	return cmp.Or(
		ifSetNumber(key+"count", d.Count, 3, 100000),
		ifSetLength(key+"window", d.Window, 30*time.Second, time.Hour),
		ifSetNumber(key+"factor", d.Factor, 2, 1000))
}

func ifSetNumber[T int | float64](key string, n, least, most T) error {
	if n == 0 {
		return nil
	}
	return checkNumber(key, n, least, most)
}

func checkNumber[T int | float64](key string, n, least, most T) error {
	if n < least || n > most {
		return invalid(key, "%v is not between %v and %v", n, least, most)
	}
	return nil
}

func ifSetLength(key string, set caddy.Duration, least, most time.Duration) error {
	if set == 0 {
		return nil
	}
	return checkLength(key, set, time.Second, least, most)
}

func checkLength(key string, set caddy.Duration, unit, least, most time.Duration) error {
	if err := duration_settings.Check(set, unit, least, most); err != nil {
		return invalid(key, "%v", err)
	}
	return nil
}

func text(set caddy.Duration) string { return duration_settings.Text(time.Duration(set)) }

func checkMode(key, mode string) error {
	if !slices.Contains(modes, mode) {
		return invalid(key, "%q is none of %v", mode, modes)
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
	modes   = []string{config.BehaviourOff, config.BehaviourDetect, config.BehaviourBlock}
	methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

	limitID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	presetLimitID = regexp.MustCompile(`^preset-[a-z0-9-]{1,56}$`)
	routePattern  = regexp.MustCompile(`^/[A-Za-z0-9._~!&'()+,;=:@%/*-]{0,255}$`)
	hostName      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$`)
	headerName    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "behaviour."+key+": "+format, args...)
}

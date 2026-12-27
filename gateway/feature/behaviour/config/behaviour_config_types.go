package config

import (
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// The scenarios, rate limits and detectors as the Caddyfile has them, with lengths of time such
// as 1m. The dashboard, the APIs and the engine use the types of the contract, which count in
// seconds: each type here says what it is there.

// ScenariosConfig holds the five fixed scenarios.
type ScenariosConfig struct {
	LoginBruteforce    ScenarioConfig `json:"login_bruteforce"`
	CredentialStuffing ScenarioConfig `json:"credential_stuffing"`
	PathProbing        ScenarioConfig `json:"path_probing"`
	AggressiveCrawl    ScenarioConfig `json:"aggressive_crawl"`
	WAFRepeat          ScenarioConfig `json:"waf_repeat"`
}

// ScenarioConfig is one scenario. A threshold that is not set takes its built-in default.
type ScenarioConfig struct {
	Mode           string         `json:"mode,omitempty" caddyfile:"dashboard"`
	Count          int            `json:"count,omitempty" caddyfile:"dashboard"`
	Window         caddy.Duration `json:"window,omitempty" caddyfile:"dashboard"`
	SlowCount      int            `json:"slow_count,omitempty" caddyfile:"dashboard"`
	SlowWindow     caddy.Duration `json:"slow_window,omitempty" caddyfile:"dashboard"`
	BaselineFactor float64        `json:"baseline_factor,omitempty" caddyfile:"dashboard"`
}

// Get returns the scenario by id, nil for an unknown one.
func (s *ScenariosConfig) Get(id string) *ScenarioConfig {
	switch id {
	case config.ScenarioLoginBruteforce:
		return &s.LoginBruteforce
	case config.ScenarioCredentialStuffing:
		return &s.CredentialStuffing
	case config.ScenarioPathProbing:
		return &s.PathProbing
	case config.ScenarioAggressiveCrawl:
		return &s.AggressiveCrawl
	case config.ScenarioWAFRepeat:
		return &s.WAFRepeat
	}
	return nil
}

func (s *ScenariosConfig) BehaviourScenarios() (all config.BehaviourScenarios) {
	for _, id := range config.ScenarioIDs {
		one := s.Get(id)
		*all.Get(id) = config.Scenario{Mode: one.Mode, Thresholds: one.Thresholds()}
	}
	return all
}

func (s *ScenarioConfig) Thresholds() config.Thresholds {
	return config.Thresholds{Count: s.Count, WindowS: duration_settings.In(s.Window, time.Second),
		SlowCount: s.SlowCount, SlowWindowS: duration_settings.In(s.SlowWindow, time.Second), BaselineFactor: s.BaselineFactor}
}

func (s *ScenarioConfig) setThresholds(t config.Thresholds) {
	s.Count, s.Window, s.SlowCount, s.SlowWindow, s.BaselineFactor = t.Count, seconds(t.WindowS), t.SlowCount, seconds(t.SlowWindowS), t.BaselineFactor
}

// DetectorsConfig holds the five fixed detectors.
type DetectorsConfig struct {
	RouteWave          DetectorConfig `json:"route_wave"`
	AccountWave        DetectorConfig `json:"account_wave"`
	ShapeWave          DetectorConfig `json:"shape_wave"`
	FingerprintCluster DetectorConfig `json:"fingerprint_cluster"`
	Inconsistency      DetectorConfig `json:"inconsistency"`
}

// DetectorConfig is one detector. A threshold that is not set takes its built-in default.
type DetectorConfig struct {
	Mode   string         `json:"mode,omitempty" caddyfile:"dashboard"`
	Count  int            `json:"count,omitempty" caddyfile:"dashboard"`
	Window caddy.Duration `json:"window,omitempty" caddyfile:"dashboard"`
	Factor float64        `json:"factor,omitempty" caddyfile:"dashboard"`
}

// Get returns the detector by id, nil for an unknown one.
func (d *DetectorsConfig) Get(id string) *DetectorConfig {
	switch id {
	case config.DetectorRouteWave:
		return &d.RouteWave
	case config.DetectorAccountWave:
		return &d.AccountWave
	case config.DetectorShapeWave:
		return &d.ShapeWave
	case config.DetectorFingerprintCluster:
		return &d.FingerprintCluster
	case config.DetectorInconsistency:
		return &d.Inconsistency
	}
	return nil
}

func (d *DetectorsConfig) DistributedDetectors() (all config.DistributedDetectors) {
	for _, id := range config.DetectorIDs {
		one := d.Get(id)
		*all.Get(id) = config.Detector{Mode: one.Mode, Thresholds: one.Thresholds()}
	}
	return all
}

func (d *DetectorConfig) Thresholds() config.DetectorThresholds {
	return config.DetectorThresholds{Count: d.Count, WindowS: duration_settings.In(d.Window, time.Second), Factor: d.Factor}
}

func (d *DetectorConfig) setThresholds(t config.DetectorThresholds) {
	d.Count, d.Window, d.Factor = t.Count, seconds(t.WindowS), t.Factor
}

// RouteTightenConfig is the strict limit for a whole route while a wave runs. Each new wave makes
// it longer by Duration, up to MaxDuration.
type RouteTightenConfig struct {
	Duration       caddy.Duration `json:"duration"`
	MaxDuration    caddy.Duration `json:"max_duration"`
	LimitPerMinute int            `json:"limit_per_minute"`
}

func (r RouteTightenConfig) RouteTighten() config.RouteTighten {
	return config.RouteTighten{Minutes: duration_settings.In(r.Duration, time.Minute), MaxMinutes: duration_settings.In(r.MaxDuration, time.Minute), LimitPerMinute: r.LimitPerMinute}
}

// AccountSlowdownConfig is the growing wait for an attacked account.
type AccountSlowdownConfig struct {
	Start caddy.Duration `json:"start"`
	Max   caddy.Duration `json:"max"`
}

func (a AccountSlowdownConfig) AccountSlowdown() config.AccountSlowdown {
	return config.AccountSlowdown{StartS: duration_settings.In(a.Start, time.Second), MaxS: duration_settings.In(a.Max, time.Second)}
}

// RateLimitConfig is how many requests one client can send to a route within a window.
type RateLimitConfig struct {
	ID                 string         `json:"id" caddyfile:"argument"`
	Label              string         `json:"label,omitempty"`
	Route              string         `json:"route"`
	Methods            []string       `json:"methods,omitempty"`
	Limit              int            `json:"limit"`
	Window             caddy.Duration `json:"window"`
	Burst              int            `json:"burst"`
	Mode               string         `json:"mode"`
	Website            string         `json:"website,omitempty"`
	ConfirmWebsiteWide bool           `json:"confirm_website_wide,omitempty"`
}

func (l RateLimitConfig) RateLimit() config.RateLimit {
	return config.RateLimit{ID: l.ID, Label: l.Label, Route: l.Route, Methods: l.Methods, Limit: l.Limit, Window: config.PeriodOf(time.Duration(l.Window)),
		Burst: l.Burst, Mode: l.Mode, Website: l.Website, ConfirmWebsiteWide: l.ConfirmWebsiteWide}
}

// rateLimitConfigOf is a limit made in the dashboard as one of the Caddyfile.
func rateLimitConfigOf(l config.RateLimit) RateLimitConfig {
	return RateLimitConfig{ID: l.ID, Label: l.Label, Route: l.Route, Methods: l.Methods, Limit: l.Limit, Window: caddy.Duration(l.Window.Length()),
		Burst: l.Burst, Mode: l.Mode, Website: l.Website, ConfirmWebsiteWide: l.ConfirmWebsiteWide}
}

func seconds(n int) caddy.Duration { return caddy.Duration(time.Duration(n) * time.Second) }

package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The scenarios, detectors and rate limits as the dashboard, the agent API and the
// records of a group name them. The settings of a gateway lie with its module
// (gateway/internal/feature/behaviour/config).

// DistributedDetectors holds the five fixed detectors.
type DistributedDetectors struct {
	RouteWave          Detector `json:"route_wave"`
	AccountWave        Detector `json:"account_wave"`
	ShapeWave          Detector `json:"shape_wave"`
	FingerprintCluster Detector `json:"fingerprint_cluster"`
	Inconsistency      Detector `json:"inconsistency"`
}

// Detector is the operator setting of one detector.
type Detector struct {
	Mode       string             `json:"mode" caddyfile:"dashboard"`
	Thresholds DetectorThresholds `json:"thresholds"`
}

// DetectorThresholds (zero = built-in default).
type DetectorThresholds struct {
	Count   int     `json:"count,omitempty" caddyfile:"dashboard"`
	WindowS int     `json:"window_s,omitempty" caddyfile:"dashboard"`
	Factor  float64 `json:"factor,omitempty" caddyfile:"dashboard"`
}

// RouteTighten is the strict route-wide limit while a wave runs.
type RouteTighten struct {
	Minutes        int `json:"minutes"`
	MaxMinutes     int `json:"max_minutes"`
	LimitPerMinute int `json:"limit_per_minute"`
}

// AccountSlowdown is the growing wait for an attacked account.
type AccountSlowdown struct {
	StartS int `json:"start_s"`
	MaxS   int `json:"max_s"`
}

// Distributed modes and detector ids.
const (
	DistributedOff     = "off"
	DistributedObserve = "observe"
	DistributedRespond = "respond"

	DetectorRouteWave          = "route_wave"
	DetectorAccountWave        = "account_wave"
	DetectorShapeWave          = "shape_wave"
	DetectorFingerprintCluster = "fingerprint_cluster"
	DetectorInconsistency      = "inconsistency"
)

// DetectorIDs lists the detectors in display order.
var DetectorIDs = []string{DetectorRouteWave, DetectorAccountWave, DetectorShapeWave, DetectorFingerprintCluster, DetectorInconsistency}

// Get returns the detector by id.
func (d *DistributedDetectors) Get(id string) *Detector {
	switch id {
	case DetectorRouteWave:
		return &d.RouteWave
	case DetectorAccountWave:
		return &d.AccountWave
	case DetectorShapeWave:
		return &d.ShapeWave
	case DetectorFingerprintCluster:
		return &d.FingerprintCluster
	case DetectorInconsistency:
		return &d.Inconsistency
	}
	return nil
}

// BehaviourScenarios holds the five fixed scenarios.
type BehaviourScenarios struct {
	LoginBruteforce    Scenario `json:"login_bruteforce"`
	CredentialStuffing Scenario `json:"credential_stuffing"`
	PathProbing        Scenario `json:"path_probing"`
	AggressiveCrawl    Scenario `json:"aggressive_crawl"`
	WAFRepeat          Scenario `json:"waf_repeat"`
}

// Scenario is the operator setting of one scenario. Zero thresholds mean
// the built-in default of the client.
type Scenario struct {
	Mode       string     `json:"mode" caddyfile:"dashboard"`
	Thresholds Thresholds `json:"thresholds"`
}

// Thresholds of a scenario (all optional).
type Thresholds struct {
	Count          int     `json:"count,omitempty" caddyfile:"dashboard"`
	WindowS        int     `json:"window_s,omitempty" caddyfile:"dashboard"`
	SlowCount      int     `json:"slow_count,omitempty" caddyfile:"dashboard"`
	SlowWindowS    int     `json:"slow_window_s,omitempty" caddyfile:"dashboard"`
	BaselineFactor float64 `json:"baseline_factor,omitempty" caddyfile:"dashboard"`
}

// RateLimit is one token-bucket limit per route and client key.
type RateLimit struct {
	ID              string   `json:"id"`
	Label           string   `json:"label,omitempty"`
	Route           string   `json:"route"`
	Methods         []string `json:"methods,omitempty"`
	Limit           int      `json:"limit"`
	Per             string   `json:"per"`
	Burst           int      `json:"burst"`
	Mode            string   `json:"mode"`
	Site            string   `json:"site,omitempty"`
	ConfirmSiteWide bool     `json:"confirm_site_wide,omitempty"`
}

// Behaviour modes.
const (
	BehaviourOff     = "off"
	BehaviourObserve = "observe"
	BehaviourBlock   = "block"
)

// Scenario ids (fixed, MVP-17).
const (
	ScenarioLoginBruteforce    = "login_bruteforce"
	ScenarioCredentialStuffing = "credential_stuffing"
	ScenarioPathProbing        = "path_probing"
	ScenarioAggressiveCrawl    = "aggressive_crawl"
	ScenarioWAFRepeat          = "waf_repeat"
)

// ScenarioIDs lists the scenarios in display order.
var ScenarioIDs = []string{ScenarioLoginBruteforce, ScenarioCredentialStuffing, ScenarioPathProbing, ScenarioAggressiveCrawl, ScenarioWAFRepeat}

// ScenarioRecommended is the recommended mode of every scenario and its
// default when the settings name none (D92). aggressive_crawl observes: search
// tools, monitoring and offices behind one address crawl fast too.
var ScenarioRecommended = map[string]string{
	ScenarioLoginBruteforce:    BehaviourBlock,
	ScenarioCredentialStuffing: BehaviourBlock,
	ScenarioPathProbing:        BehaviourBlock,
	ScenarioAggressiveCrawl:    BehaviourObserve,
	ScenarioWAFRepeat:          BehaviourBlock,
}

// BehaviourPresets lists every preset (the default when none is configured).
var BehaviourPresets = []string{"wordpress", "joomla", "drupal", "nextcloud", "typo3", "laravel", "generic"}

// Get returns the scenario by id.
func (b *BehaviourScenarios) Get(id string) *Scenario {
	switch id {
	case ScenarioLoginBruteforce:
		return &b.LoginBruteforce
	case ScenarioCredentialStuffing:
		return &b.CredentialStuffing
	case ScenarioPathProbing:
		return &b.PathProbing
	case ScenarioAggressiveCrawl:
		return &b.AggressiveCrawl
	case ScenarioWAFRepeat:
		return &b.WAFRepeat
	}
	return nil
}

// SiteWideRoute reports whether a route pattern consists of wildcards only
// (schema: ^/*[*][/*]*$), i.e. matches every path of the site.
func SiteWideRoute(route string) bool {
	return strings.Contains(route, "*") && strings.Trim(route, "/*") == ""
}

// ParsePer parses the `per` of a rate limit ("10s", "1m", "1h"; at most 24 h).
func ParsePer(per string) (time.Duration, error) {
	if len(per) < 2 {
		return 0, fmt.Errorf("per %q", per)
	}
	n, err := strconv.Atoi(per[:len(per)-1])
	if err != nil || n < 1 {
		return 0, fmt.Errorf("per %q", per)
	}
	var unit time.Duration
	switch per[len(per)-1] {
	case 's':
		unit = time.Second
	case 'm':
		unit = time.Minute
	case 'h':
		unit = time.Hour
	default:
		return 0, fmt.Errorf("per %q", per)
	}
	d := time.Duration(n) * unit
	if d > 24*time.Hour {
		return 0, fmt.Errorf("per %q longer than 24h", per)
	}
	return d, nil
}

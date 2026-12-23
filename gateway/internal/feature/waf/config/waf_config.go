// Package config is what an operator can set for the rule repositories, and what people
// change of it while the gateway runs:
//
//   - WAFConfig: the JSON of the Caddy module schild.waf. A change needs a restart.
//   - WAFRuntimeConfig: the changes made in the dashboard or over the agent API
//
// WAFConfig.With puts both together. The package imports nothing of the feature, so the
// module and the service can both use it.
package config

import (
	"regexp"
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
)

// WAFConfig are the settings of the rule repositories (D73, contract/rules). In Caddy's
// JSON they are
//
//	apps.schild.modules.waf
//
// The body limits and the evaluation slots are not here: they belong to the core, in the
// section waf of schild.yaml.
type WAFConfig struct {
	CRS      CRSConfig      `json:"crs"`
	Crowdsec CrowdsecConfig `json:"crowdsec"`
	Local    LocalConfig    `json:"local"`

	// OnlyDetects: schild.yaml still has the old mode observe, so a repository without
	// a state detects (D89).
	OnlyDetects bool `json:"-"`
}

// CRSConfig is the OWASP CRS, embedded in the binary. It blocks by anomaly score.
type CRSConfig struct {
	// State is off, detect or block. Empty stays empty after SetDefaults: the APIs say
	// whether the operator chose the state. With fills it in.
	State                   string `json:"state"`
	ParanoiaLevel           int    `json:"paranoia_level"`
	InboundAnomalyThreshold int    `json:"inbound_anomaly_threshold"`
	// LivewireException leaves the signed Livewire snapshot uninspected (D52).
	LivewireException *bool    `json:"livewire_exception"`
	DisabledRules     []string `json:"disabled_rules"`
}

// CrowdsecConfig are the virtual patches of the public CrowdSec Hub
// (contracts/crowdsec-hub.md).
type CrowdsecConfig struct {
	State      string `json:"state"` // as CRSConfig.State
	AutoUpdate *bool  `json:"auto_update"`
	IntervalS  int    `json:"interval_s"`
	// Pin is a commit of the hub: its rules are loaded once and no others.
	Pin           string   `json:"pin"`
	DisabledRules []string `json:"disabled_rules"`
	// SettlingS is how long a rule from an update only detects.
	SettlingS *int `json:"settling_s"`
}

// LocalConfig are the operator's own files.
type LocalConfig struct {
	State         string   `json:"state"` // as CRSConfig.State
	Dir           string   `json:"dir"`
	DisabledRules []string `json:"disabled_rules"`
}

// Defaults of what is not set.
const (
	defaultIntervalS = 3600
	defaultSettlingS = 86400
	defaultLocalDir  = "/etc/schild/rules.d"
)

// State returns the state of a repository, "" when nobody set it.
func (c *WAFConfig) State(repository string) string {
	if s := c.state(repository); s != nil {
		return *s
	}
	return ""
}

func (c *WAFConfig) state(repository string) *string {
	switch repository {
	case rules.RepoCRS:
		return &c.CRS.State
	case rules.RepoCrowdsec:
		return &c.Crowdsec.State
	case rules.RepoLocal:
		return &c.Local.State
	}
	return nil
}

// Disabled returns the disabled_rules of a repository.
func (c *WAFConfig) Disabled(repository string) []string {
	switch repository {
	case rules.RepoCRS:
		return c.CRS.DisabledRules
	case rules.RepoCrowdsec:
		return c.Crowdsec.DisabledRules
	case rules.RepoLocal:
		return c.Local.DisabledRules
	}
	return nil
}

// SetDefaults fills in what is not set, but the states (CRSConfig.State).
func (c *WAFConfig) SetDefaults() {
	defaultTo(&c.CRS.ParanoiaLevel, config.DefaultParanoiaLevel)
	defaultTo(&c.CRS.InboundAnomalyThreshold, config.DefaultInboundAnomalyThreshold)
	defaultTo(&c.Crowdsec.IntervalS, defaultIntervalS)
	defaultTo(&c.Local.Dir, defaultLocalDir)
	if c.CRS.LivewireException == nil {
		c.CRS.LivewireException = new(true)
	}
	if c.Crowdsec.AutoUpdate == nil {
		c.Crowdsec.AutoUpdate = new(true)
	}
	if c.Crowdsec.SettlingS == nil {
		c.Crowdsec.SettlingS = new(defaultSettlingS)
	}
}

// defaultTo sets v when it has no value yet.
func defaultTo[T comparable](v *T, value T) {
	var none T
	if *v == none {
		*v = value
	}
}

// Check refuses settings the rules cannot run with. Call it after SetDefaults.
func (c *WAFConfig) Check() error {
	for _, id := range rules.Repositories {
		if s := c.State(id); s != "" {
			if err := checkState(id, s); err != nil {
				return err
			}
		}
	}
	if err := checkNumbers(
		number{"crs.paranoia_level", c.CRS.ParanoiaLevel, 1, maxParanoiaLevel},
		number{"crs.inbound_anomaly_threshold", c.CRS.InboundAnomalyThreshold, 1, maxInboundAnomalyThreshold},
		number{"crowdsec.interval_s", c.Crowdsec.IntervalS, 300, 604800},
		number{"crowdsec.settling_s", *c.Crowdsec.SettlingS, 0, 2592000},
	); err != nil {
		return err
	}
	if c.Crowdsec.Pin != "" && !commit.MatchString(c.Crowdsec.Pin) {
		return invalid("crowdsec.pin", "%q is not a commit of 40 hex digits", c.Crowdsec.Pin)
	}
	if !absolutePath.MatchString(c.Local.Dir) {
		return invalid("local.dir", "%q is not an absolute path of letters, digits and ._/-", c.Local.Dir)
	}
	for _, l := range []struct {
		key  string
		list []string
		form *regexp.Regexp
	}{
		{"crs.disabled_rules", c.CRS.DisabledRules, crsRule},
		{"crowdsec.disabled_rules", c.Crowdsec.DisabledRules, crowdsecRule},
		{"local.disabled_rules", c.Local.DisabledRules, localRule},
	} {
		if err := checkRules(l.key, l.list, l.form); err != nil {
			return err
		}
	}
	return nil
}

const (
	maxParanoiaLevel           = 4
	maxInboundAnomalyThreshold = 100
	maxDisabledRules           = 1000
)

var (
	absolutePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,511}$`)
	commit       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	crsRule      = regexp.MustCompile(`^9[0-9]{5}$`)
	crowdsecRule = regexp.MustCompile(`^crowdsecurity/vpatch-[A-Za-z0-9._-]{1,128}$`)
	localRule    = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
)

func checkState(repository, state string) error {
	if state != rules.StateOff && state != rules.StateDetect && state != rules.StateBlock {
		return invalid(repository+".state", "%q is not off, detect or block", state)
	}
	return nil
}

type number struct {
	key             string
	value, min, max int
}

func checkNumbers(numbers ...number) error {
	for _, n := range numbers {
		if n.value < n.min || n.value > n.max {
			return invalid(n.key, "%d is not between %d and %d", n.value, n.min, n.max)
		}
	}
	return nil
}

func checkRules(key string, list []string, form *regexp.Regexp) error {
	if len(list) > maxDisabledRules {
		return invalid(key, "more than %d", maxDisabledRules)
	}
	for i, r := range list {
		if !form.MatchString(r) {
			return invalid(key, "%q is no rule of this repository", r)
		}
		if slices.Contains(list[:i], r) {
			return invalid(key, "%q is twice in the list", r)
		}
	}
	return nil
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "waf."+key+": "+format, args...)
}

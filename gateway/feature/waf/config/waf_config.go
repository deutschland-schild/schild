// Package config is what an operator can set for the rule repositories, and what people
// change of it while the gateway runs:
//
//   - WAFConfig: the JSON of the Caddy module schild.waf. A change needs a restart.
//   - WAFRuntimeConfig: the changes made in the dashboard or over the agent API
//
// WAFConfig.With puts both together. The package imports nothing of the feature, so the
// module and the service can both use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"regexp"
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// WAFConfig are the settings of the rule repositories (D73, contract/rules). In Caddy's
// JSON they are
//
//	apps.schild.modules.waf
type WAFConfig struct {
	// EvalTimeoutMS is how long the rules may take for one request. After it the request is
	// answered with an error (ADR-0003).
	EvalTimeoutMS int `json:"eval_timeout_ms"`
	// MaxConcurrentEvals is how many requests are inspected at once. 0: it follows from the
	// processors.
	MaxConcurrentEvals int `json:"max_concurrent_evals"`
	// QueueWaitMS is how long a request waits for its turn.
	QueueWaitMS int `json:"queue_wait_ms"`

	CRS      CRSConfig      `json:"crs"`
	Crowdsec CrowdsecConfig `json:"crowdsec"`
	Local    LocalConfig    `json:"local"`
}

// CRSConfig is the OWASP CRS, embedded in the binary. It blocks by anomaly score.
type CRSConfig struct {
	// Mode has no default from SetDefaults: the APIs say whether the operator chose it.
	// With fills it in.
	Mode rules.EnforcementMode `json:"mode,omitzero" caddyfile:"dashboard"`
	// Zero is not set, as for Mode.
	ParanoiaLevel           int `json:"paranoia_level" caddyfile:"dashboard"`
	InboundAnomalyThreshold int `json:"inbound_anomaly_threshold" caddyfile:"dashboard"`
	// LivewireException leaves the signed Livewire snapshot uninspected (D52).
	LivewireException *bool    `json:"livewire_exception"`
	DisabledRules     []string `json:"disabled_rules"`
}

// FixedNumbers are the keys of the numbers the config sets: nobody can change them in the
// dashboard.
func (c *CRSConfig) FixedNumbers() []string {
	fixed := []string{}
	if c.ParanoiaLevel != 0 {
		fixed = append(fixed, "paranoia_level")
	}
	if c.InboundAnomalyThreshold != 0 {
		fixed = append(fixed, "inbound_anomaly_threshold")
	}
	return fixed
}

// CrowdsecConfig are the virtual patches of the public CrowdSec Hub
// (contracts/crowdsec-hub.md).
type CrowdsecConfig struct {
	Mode                rules.EnforcementMode `json:"mode,omitzero" caddyfile:"dashboard"` // as CRSConfig.Mode
	AutoUpdate          *bool                 `json:"auto_update"`
	AutoUpdateIntervalS int                   `json:"auto_update_interval_s"`
	// Pin is a commit of the hub: its rules are loaded once and no others.
	Pin           string   `json:"pin"`
	DisabledRules []string `json:"disabled_rules"`
	// SettlingS is how long a rule from an update only detects.
	SettlingS *int `json:"settling_s"`
}

// LocalConfig are the operator's own files.
type LocalConfig struct {
	Mode          rules.EnforcementMode `json:"mode,omitzero" caddyfile:"dashboard"` // as CRSConfig.Mode
	Dir           string                `json:"dir"`
	DisabledRules []string              `json:"disabled_rules"`
}

// Defaults of what is not set.
const (
	defaultEvalTimeoutMS       = 1000
	defaultQueueWaitMS         = 100
	defaultAutoUpdateIntervalS = 3600
	defaultSettlingS           = 86400
	defaultLocalDir            = "/etc/schild/rules.d"
)

// EnforcementMode returns the mode of a repository, none when nobody set it.
func (c *WAFConfig) EnforcementMode(repository rules.Repository) rules.EnforcementMode {
	switch repository {
	case rules.RepoCRS:
		return c.CRS.Mode
	case rules.RepoCrowdsec:
		return c.Crowdsec.Mode
	case rules.RepoLocal:
		return c.Local.Mode
	}
	return rules.EnforcementMode{}
}

// Disabled returns the disabled_rules of a repository.
func (c *WAFConfig) Disabled(repository rules.Repository) []string {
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

// SetDefaults fills in what is not set, but what people can change in the dashboard: With has
// to see whether the config sets it.
func (c *WAFConfig) SetDefaults() {
	config_defaults.SetIfZero(&c.EvalTimeoutMS, defaultEvalTimeoutMS)
	config_defaults.SetIfZero(&c.QueueWaitMS, defaultQueueWaitMS)
	config_defaults.SetIfZero(&c.Crowdsec.AutoUpdateIntervalS, defaultAutoUpdateIntervalS)
	config_defaults.SetIfZero(&c.Local.Dir, defaultLocalDir)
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

// Check refuses settings the rules cannot run with. Call it after SetDefaults.
func (c *WAFConfig) Check() error {
	if c.MaxConcurrentEvals == 1 {
		return invalid("max_concurrent_evals", "at least 2: an expensive inspection must not hold up the others")
	}
	if err := checkNumbers(
		number{"eval_timeout_ms", c.EvalTimeoutMS, 5, 10000},
		number{"max_concurrent_evals", c.MaxConcurrentEvals, 0, 1024},
		number{"queue_wait_ms", c.QueueWaitMS, 1, 10000},
		number{"crs.paranoia_level", c.CRS.ParanoiaLevel, 0, maxParanoiaLevel},
		number{"crs.inbound_anomaly_threshold", c.CRS.InboundAnomalyThreshold, 0, maxInboundAnomalyThreshold},
		number{"crowdsec.auto_update_interval_s", c.Crowdsec.AutoUpdateIntervalS, 300, 604800},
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

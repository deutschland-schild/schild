package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
)

// WAFRuntimeConfig is what people changed in the dashboard or over the agent API while the
// gateway runs. What is nil or no mode is not set. A value of WAFConfig is fixed, and a
// change of it here has no effect (WAFConfig.With). It is stored in schild.db
// (waf_runtime_config_v1) and shared with the group:
//
//	{"crs": {"mode": "detect", "paranoia_level": 2}, "local": {"mode": "off"}}
type WAFRuntimeConfig struct {
	CRS      CRSRuntimeConfig        `json:"crs,omitzero"`
	Crowdsec RepositoryRuntimeConfig `json:"crowdsec,omitzero"`
	Local    RepositoryRuntimeConfig `json:"local,omitzero"`
}

// CRSRuntimeConfig are the changes of the OWASP CRS.
type CRSRuntimeConfig struct {
	RepositoryRuntimeConfig
	ParanoiaLevel           *int `json:"paranoia_level,omitempty"`
	InboundAnomalyThreshold *int `json:"inbound_anomaly_threshold,omitempty"`
}

// RepositoryRuntimeConfig are the changes every repository can have.
type RepositoryRuntimeConfig struct {
	Mode rules.EnforcementMode `json:"mode,omitzero"`
}

// ParseWAFRuntimeConfig reads the stored JSON, nil for no change, and checks it. It refuses
// a key it does not know: what an operator or another gateway set must not get lost
// without a word.
func ParseWAFRuntimeConfig(stored json.RawMessage) (WAFRuntimeConfig, error) {
	var c WAFRuntimeConfig
	if len(stored) == 0 {
		return c, nil
	}
	d := json.NewDecoder(bytes.NewReader(stored))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return WAFRuntimeConfig{}, invalid("changes", "%v", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return WAFRuntimeConfig{}, invalid("changes", "text after the JSON")
	}
	if err := c.Check(); err != nil {
		return WAFRuntimeConfig{}, err
	}
	return c, nil
}

// Check refuses values the rules cannot run with.
func (c WAFRuntimeConfig) Check() error {
	var numbers []number
	if v := c.CRS.ParanoiaLevel; v != nil {
		numbers = append(numbers, number{"crs.paranoia_level", *v, 1, maxParanoiaLevel})
	}
	if v := c.CRS.InboundAnomalyThreshold; v != nil {
		numbers = append(numbers, number{"crs.inbound_anomaly_threshold", *v, 1, maxInboundAnomalyThreshold})
	}
	return checkNumbers(numbers...)
}

// EnforcementMode returns the changed mode of a repository, none when nobody changed it.
func (c WAFRuntimeConfig) EnforcementMode(repository rules.Repository) rules.EnforcementMode {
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

// SetEnforcementMode changes the mode of a repository. No mode takes the change back.
func (c *WAFRuntimeConfig) SetEnforcementMode(repository rules.Repository, mode rules.EnforcementMode) {
	switch repository {
	case rules.RepoCRS:
		c.CRS.Mode = mode
	case rules.RepoCrowdsec:
		c.Crowdsec.Mode = mode
	case rules.RepoLocal:
		c.Local.Mode = mode
	}
}

// With returns the settings in force: c, with what people changed where c says nothing, and
// the defaults for the rest.
func (c WAFConfig) With(changes WAFRuntimeConfig) WAFConfig {
	c.CRS.Mode = cmp.Or(c.CRS.Mode, changes.CRS.Mode, rules.DefaultEnforcementMode(rules.RepoCRS))
	c.Crowdsec.Mode = cmp.Or(c.Crowdsec.Mode, changes.Crowdsec.Mode, rules.DefaultEnforcementMode(rules.RepoCrowdsec))
	c.Local.Mode = cmp.Or(c.Local.Mode, changes.Local.Mode, rules.DefaultEnforcementMode(rules.RepoLocal))
	c.CRS.ParanoiaLevel = cmp.Or(c.CRS.ParanoiaLevel, valueOrZero(changes.CRS.ParanoiaLevel), config.DefaultParanoiaLevel)
	c.CRS.InboundAnomalyThreshold = cmp.Or(c.CRS.InboundAnomalyThreshold, valueOrZero(changes.CRS.InboundAnomalyThreshold), config.DefaultInboundAnomalyThreshold)
	return c
}

func valueOrZero(v *int) int {
	if v == nil {
		return 0
	}
	return *v
}

package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"

	"github.com/deutschland-schild/schild/contract/rules"
)

// WAFRuntimeConfig is what people changed in the dashboard or over the agent API while the
// gateway runs. What is nil or no state is not set: the value of WAFConfig holds. It is stored in schild.db
// (waf_runtime_config_v1) and shared with the group:
//
//	{"crs": {"state": "detect", "paranoia_level": 2}, "local": {"state": "off"}}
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
	State rules.State `json:"state,omitzero"`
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

// State returns the changed state of a repository, none when nobody changed it.
func (c WAFRuntimeConfig) State(repository rules.Repository) rules.State {
	switch repository {
	case rules.RepoCRS:
		return c.CRS.State
	case rules.RepoCrowdsec:
		return c.Crowdsec.State
	case rules.RepoLocal:
		return c.Local.State
	}
	return rules.State{}
}

// SetState changes the state of a repository. No state takes the change back.
func (c *WAFRuntimeConfig) SetState(repository rules.Repository, state rules.State) {
	switch repository {
	case rules.RepoCRS:
		c.CRS.State = state
	case rules.RepoCrowdsec:
		c.Crowdsec.State = state
	case rules.RepoLocal:
		c.Local.State = state
	}
}

// With returns the settings in force: c, with what people changed since in its place, and
// a state for every repository.
func (c WAFConfig) With(changes WAFRuntimeConfig) WAFConfig {
	c.CRS.State = cmp.Or(changes.CRS.State, c.CRS.State, rules.DefaultState(rules.RepoCRS))
	c.Crowdsec.State = cmp.Or(changes.Crowdsec.State, c.Crowdsec.State, rules.DefaultState(rules.RepoCrowdsec))
	c.Local.State = cmp.Or(changes.Local.State, c.Local.State, rules.DefaultState(rules.RepoLocal))
	if v := changes.CRS.ParanoiaLevel; v != nil {
		c.CRS.ParanoiaLevel = *v
	}
	if v := changes.CRS.InboundAnomalyThreshold; v != nil {
		c.CRS.InboundAnomalyThreshold = *v
	}
	return c
}

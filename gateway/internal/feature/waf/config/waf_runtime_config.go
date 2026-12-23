package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/deutschland-schild/schild/contract/rules"
)

// WAFRuntimeConfig is what people changed in the dashboard or over the agent API while the
// gateway runs. A nil value is not set: that of WAFConfig holds. It is stored in schild.db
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
	State *string `json:"state,omitempty"`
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
	for _, id := range rules.Repositories {
		if s := c.State(id); s != nil {
			if err := checkState(id, *s); err != nil {
				return err
			}
		}
	}
	var numbers []number
	if v := c.CRS.ParanoiaLevel; v != nil {
		numbers = append(numbers, number{"crs.paranoia_level", *v, 1, maxParanoiaLevel})
	}
	if v := c.CRS.InboundAnomalyThreshold; v != nil {
		numbers = append(numbers, number{"crs.inbound_anomaly_threshold", *v, 1, maxInboundAnomalyThreshold})
	}
	return checkNumbers(numbers...)
}

// State returns the changed state of a repository, nil when nobody changed it.
func (c WAFRuntimeConfig) State(repository string) *string {
	switch repository {
	case rules.RepoCRS:
		return c.CRS.State
	case rules.RepoCrowdsec:
		return c.Crowdsec.State
	case rules.RepoLocal:
		return c.Local.State
	}
	return nil
}

// SetState changes the state of a repository, nil takes the change back.
func (c *WAFRuntimeConfig) SetState(repository string, state *string) {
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
	for _, id := range rules.Repositories {
		state := c.state(id) // of the copy
		switch changed := changes.State(id); {
		case changed != nil:
			*state = *changed
		case *state != "":
		case c.OnlyDetects:
			*state = rules.StateDetect
		default:
			*state = rules.DefaultState(id)
		}
	}
	if v := changes.CRS.ParanoiaLevel; v != nil {
		c.CRS.ParanoiaLevel = *v
	}
	if v := changes.CRS.InboundAnomalyThreshold; v != nil {
		c.CRS.InboundAnomalyThreshold = *v
	}
	return c
}

package waf

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
)

// RuntimeConfigKey is the row of schild.db with what people changed of the settings while the
// gateway runs (config.WAFRuntimeConfig).
const RuntimeConfigKey = "waf_runtime_config_v1"

// SwitchedOn names the rule repositories that the value of RuntimeConfigKey switches on, for a
// gateway without the module. A value that cannot be read switches all of them on: no request
// may pass uninspected because of it.
func SwitchedOn(stored json.RawMessage) []rules.Repository {
	if len(stored) == 0 {
		return nil
	}
	var repositories map[string]struct {
		State rules.EnforcementMode `json:"state"`
	}
	if err := json.Unmarshal(stored, &repositories); err != nil {
		return rules.Repositories()
	}
	var on []rules.Repository
	for _, id := range rules.Repositories() {
		if state := repositories[id.String()].State; !state.IsZero() && state != rules.EnforcementOff {
			on = append(on, id)
		}
	}
	return on
}

// CRSInForce is the state of the OWASP CRS and its settings. Without the module (r is nil)
// it is off, with the values it would have.
func CRSInForce(r Rules) (state rules.EnforcementMode, s ruleset.CRSSettings) {
	if r == nil {
		return rules.EnforcementOff, ruleset.CRSSettings{ParanoiaLevel: config.DefaultParanoiaLevel, InboundAnomalyThreshold: config.DefaultInboundAnomalyThreshold}
	}
	return r.State(rules.RepoCRS), r.CRSSettings()
}

// CrowdsecSettings are the settings in force of the repository crowdsec, for the source of
// its rules.
type CrowdsecSettings struct {
	State         rules.EnforcementMode
	AutoUpdate    bool
	IntervalS     int
	Pin           string // a commit of the hub, "" for the newest rules
	DisabledRules []string
	SettlingS     int
}

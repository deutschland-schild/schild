package waf

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The rows of schild.db of the module.
const (
	// RuntimeConfigKey has what people changed of the settings while the gateway runs
	// (config.WAFRuntimeConfig).
	RuntimeConfigKey = "waf_runtime_config_v1"
	// RuleOwnersKey has who set the state of each rule repository (ADR-0004).
	RuleOwnersKey = "rules_state_by_v1"
)

// StoredRows is schild.db (store.Store). The interface keeps the store out of this package,
// which the gate asks for every request.
type StoredRows interface {
	// GetOrNil returns the row of key, nil when there is none.
	GetOrNil(ctx context.Context, key string) ([]byte, error)
}

// StoredRuntimeConfig returns the row RuntimeConfigKey, nil for no change. While there is
// none, it is what a version before stored in the part rules of the settings overlay, and
// fromBefore is true.
func StoredRuntimeConfig(ctx context.Context, rows StoredRows) (stored json.RawMessage, fromBefore bool, err error) {
	stored, err = rows.GetOrNil(ctx, RuntimeConfigKey)
	if err != nil {
		return nil, false, fmt.Errorf("settings of the rules: %w", err)
	}
	if stored != nil {
		return stored, false, nil
	}
	raw, err := rows.GetOrNil(ctx, "settings_overlay_v1")
	if err != nil {
		return nil, false, fmt.Errorf("settings of the rules: %w", err)
	}
	if raw == nil {
		return nil, false, nil
	}
	var overlay struct {
		Rules json.RawMessage `json:"rules"`
	}
	if json.Unmarshal(raw, &overlay) != nil {
		return nil, false, nil // the core does not apply such an overlay either
	}
	return overlay.Rules, len(overlay.Rules) > 0, nil
}

// SwitchedOn names the rule repositories that stored changes switch on, for a gateway
// without the module. What cannot be read counts as on: no request may pass uninspected
// because of it.
func SwitchedOn(stored json.RawMessage) []rules.Repository {
	if len(stored) == 0 {
		return nil
	}
	var repositories map[string]struct {
		State rules.State `json:"state"`
	}
	if err := json.Unmarshal(stored, &repositories); err != nil {
		return rules.Repositories()
	}
	var on []rules.Repository
	for _, id := range rules.Repositories() {
		if state := repositories[id.String()].State; !state.IsZero() && state != rules.StateOff {
			on = append(on, id)
		}
	}
	return on
}

// ChecksStoredSettings is the factory of the module that inspects requests. `schild status`
// and `schild preflight` ask it, which have no service.
type ChecksStoredSettings interface {
	// CheckStoredSettings says why changes in schild.db cannot be used, so that the
	// module does not apply them.
	CheckStoredSettings(ctx context.Context, rows StoredRows) error
}

// CRSInForce is the state of the OWASP CRS and its settings. Without the module (r is nil)
// it is off, with the values it would have.
func CRSInForce(r Rules) (state rules.State, s ruleset.CRSSettings) {
	if r == nil {
		return rules.StateOff, ruleset.CRSSettings{ParanoiaLevel: config.DefaultParanoiaLevel, InboundAnomalyThreshold: config.DefaultInboundAnomalyThreshold}
	}
	return r.State(rules.RepoCRS), r.CRSSettings()
}

// CrowdsecSettings are the settings in force of the repository crowdsec, for the source of
// its rules.
type CrowdsecSettings struct {
	State         rules.State
	AutoUpdate    bool
	IntervalS     int
	Pin           string // a commit of the hub, "" for the newest rules
	DisabledRules []string
	SettlingS     int
}

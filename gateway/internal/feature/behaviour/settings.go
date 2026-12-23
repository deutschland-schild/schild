package behaviour

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/contract/config"
)

// The module holds its settings, and the core stores what people change in them while the
// gateway runs. So the core asks the module what both together give, before it stores or
// takes a change, and tells it the change with modules.TakesSettings.

// StoredSettings is what people changed, as the core has it in schild.db and shares it with
// the group.
type StoredSettings struct {
	// Change is the part behaviour of settings_overlay_v1, empty for none.
	Change json.RawMessage
	// RateLimits are those made in the dashboard (behaviour_rate_limits_v1).
	RateLimits []config.RateLimit
}

// MergesSettings is the module, and also what Caddy makes of its JSON before the module runs
// (its SchildServiceFactory): at the start, at a reload, and in a command of the host.
type MergesSettings interface {
	// MergeSettings returns the settings of the config with stored over them. It changes
	// nothing. The error says why stored does not fit.
	MergeSettings(stored StoredSettings) (SettingsInForce, error)
}

// SettingsInForce are the settings of the config with what people changed.
type SettingsInForce struct {
	Presets          []string
	PresetLimits     string
	PresetLimitModes map[string]string
	Scenarios        config.BehaviourScenarios
	// RateLimits are those of the config, then those made in the dashboard. The limits
	// of the presets are only in RulesInForce.
	RateLimits      []config.RateLimit
	LearningDays    int
	Routes          []string
	Detectors       config.DistributedDetectors
	RouteTighten    config.RouteTighten
	AccountSlowdown config.AccountSlowdown
	JA4Header       string
}

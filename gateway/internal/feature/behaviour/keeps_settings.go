package behaviour

import (
	"context"

	"github.com/deutschland-schild/schild/contract/config"
)

// The module holds its settings: those of the config, and what people change in them while
// the gateway runs. It stores a change, writes it to the audit log and shares it with the
// group itself.

// KeepsSettings is how others read and change the settings of the module. A change is in
// force when the call returns. An error means that nothing changed.
type KeepsSettings interface {
	Settings() SettingsInForce
	// ChangeScenarios sets the modes and thresholds of scenarios and the modes of preset
	// limits, each by its id. New thresholds of a scenario replace all that were set
	// before: a zero field takes the value of the config again.
	ChangeScenarios(ctx context.Context, modes map[string]string, thresholds map[string]config.Thresholds, presetLimitModes map[string]string) error
	// ChangeDetectors is ChangeScenarios for the detectors of distributed attacks.
	ChangeDetectors(ctx context.Context, modes map[string]string, thresholds map[string]config.DetectorThresholds) error
	// DashboardLimits are the rate limits made in the dashboard. SetDashboardLimits
	// replaces them all.
	DashboardLimits() []config.RateLimit
	SetDashboardLimits(ctx context.Context, limits []config.RateLimit) error
	// SettingsDropped: what people changed before did not fit the config at the start and
	// is not applied, and nobody has saved it again since.
	SettingsDropped() bool
	// CheckSettings returns an error when what people changed does not fit the config of
	// this module. A reload asks before it replaces the running module.
	CheckSettings() error
}

// ReadsStoredSettings is the module as Caddy makes it from its JSON, before it runs: for a
// command of the host.
type ReadsStoredSettings interface {
	// DroppedSettings says what a start would not apply of the changes stored in st, one
	// line for each. It changes nothing.
	DroppedSettings(ctx context.Context, st StoredValues) []string
}

// StoredValues are the values of schild.db by their key.
type StoredValues interface {
	Get(ctx context.Context, key string) ([]byte, error)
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

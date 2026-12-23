package impl

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
)

// MergeSettings is behaviour.MergesSettings for the settings base of a config.
func MergeSettings(base config.BehaviourConfig, stored behaviour.StoredSettings) (behaviour.SettingsInForce, error) {
	s, err := effectiveSettings(base, stored)
	if err != nil {
		return behaviour.SettingsInForce{}, err
	}
	return inForce(&s), nil
}

func effectiveSettings(base config.BehaviourConfig, stored behaviour.StoredSettings) (config.BehaviourConfig, error) {
	change, err := config.ReadRuntimeConfig(stored.Change, stored.RateLimits)
	if err != nil {
		return config.BehaviourConfig{}, err
	}
	return config.EffectiveSettings(base, change)
}

func inForce(s *config.BehaviourConfig) behaviour.SettingsInForce {
	d := &s.Distributed
	return behaviour.SettingsInForce{Presets: s.Presets, PresetLimits: s.PresetLimits, PresetLimitModes: s.PresetLimitModes, Scenarios: s.Scenarios, RateLimits: s.RateLimits,
		LearningDays: d.LearningDays, Routes: d.Routes, Detectors: d.Detectors, RouteTighten: d.Responses.RouteTighten, AccountSlowdown: d.Responses.AccountSlowdown,
		JA4Header: d.Fingerprint.JA4Header}
}

// MergeSettings answers from the config of this service, whatever is in force now.
func (m *BehaviourService) MergeSettings(stored behaviour.StoredSettings) (behaviour.SettingsInForce, error) {
	return MergeSettings(m.config, stored)
}

func (m *BehaviourService) Settings() behaviour.SettingsInForce { return inForce(m.settings.Load()) }

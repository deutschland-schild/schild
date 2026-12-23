package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
)

// BehaviourRuntimeConfig is what people change while the gateway runs, in the dashboard or
// over the API. The core stores it in schild.db and a group shares it. What is not set
// keeps the value of BehaviourConfig.
//
// The json tags are the format of the part behaviour of settings_overlay_v1. An older or
// newer gateway of the group reads it too, so they do not change.
type BehaviourRuntimeConfig struct {
	PresetLimitModes map[string]string         `json:"preset_limit_modes,omitempty"`
	Scenarios        map[string]ScenarioChange `json:"scenarios,omitempty"`
	Distributed      DistributedChange         `json:"distributed"`
	// RateLimits come after those of BehaviourConfig and replace none. They are stored
	// on their own (behaviour_rate_limits_v1).
	RateLimits []config.RateLimit `json:"-"`
}

// ScenarioChange is the change of one scenario.
type ScenarioChange struct {
	Mode       *string          `json:"mode,omitempty"`
	Thresholds ThresholdsChange `json:"thresholds"`
}

// ThresholdsChange are pointers, because a stored 0 is an error and not "not set".
type ThresholdsChange struct {
	Count          *int     `json:"count,omitempty"`
	WindowS        *int     `json:"window_s,omitempty"`
	SlowCount      *int     `json:"slow_count,omitempty"`
	SlowWindowS    *int     `json:"slow_window_s,omitempty"`
	BaselineFactor *float64 `json:"baseline_factor,omitempty"`
}

// DistributedChange is the change of the detectors, by their id.
type DistributedChange struct {
	Detectors map[string]DetectorChange `json:"detectors,omitempty"`
}

// DetectorChange is the change of one detector.
type DetectorChange struct {
	Mode       *string                  `json:"mode,omitempty"`
	Thresholds DetectorThresholdsChange `json:"thresholds"`
}

// DetectorThresholdsChange is ThresholdsChange for a detector.
type DetectorThresholdsChange struct {
	Count   *int     `json:"count,omitempty"`
	WindowS *int     `json:"window_s,omitempty"`
	Factor  *float64 `json:"factor,omitempty"`
}

// ReadRuntimeConfig reads the stored change, empty for none, and the stored rate limits. An
// unknown key is an error: it may be a protection this version does not know.
func ReadRuntimeConfig(stored json.RawMessage, limits []config.RateLimit) (BehaviourRuntimeConfig, error) {
	change := BehaviourRuntimeConfig{}
	if len(stored) > 0 {
		d := json.NewDecoder(bytes.NewReader(stored))
		d.DisallowUnknownFields()
		if err := d.Decode(&change); err != nil {
			return BehaviourRuntimeConfig{}, fmt.Errorf("behaviour: %w", err)
		}
	}
	change.RateLimits = slices.Clone(limits)
	return change, nil
}

// Check refuses what fits no BehaviourConfig. EffectiveSettings checks the rest, such as an
// id of a rate limit that both have.
func (c *BehaviourRuntimeConfig) Check() error {
	if err := checkPresetLimitModes(c.PresetLimitModes); err != nil {
		return err
	}
	for id, scenario := range c.Scenarios {
		if !slices.Contains(config.ScenarioIDs, id) {
			return invalid("scenarios", "%q is none of %v", id, config.ScenarioIDs)
		}
		if m := scenario.Mode; m != nil && *m != modeChallenge {
			if err := checkMode("scenarios."+id+".mode", *m, limitModes); err != nil {
				return err
			}
		}
		t := scenario.Thresholds
		if zero(t.Count) || zero(t.WindowS) || zero(t.SlowCount) || zero(t.SlowWindowS) || zero(t.BaselineFactor) {
			return invalid("scenarios."+id+".thresholds", "0 is no threshold")
		}
		var alone config.Thresholds
		t.changeTo(&alone)
		if err := checkThresholds(id, alone); err != nil {
			return err
		}
	}
	for id, detector := range c.Distributed.Detectors {
		if !slices.Contains(config.DetectorIDs, id) {
			return invalid("distributed.detectors", "%q is none of %v", id, config.DetectorIDs)
		}
		if m := detector.Mode; m != nil {
			if err := checkMode("distributed.detectors."+id+".mode", *m, detectorModes); err != nil {
				return err
			}
		}
		t := detector.Thresholds
		if zero(t.Count) || zero(t.WindowS) || zero(t.Factor) {
			return invalid("distributed.detectors."+id+".thresholds", "0 is no threshold")
		}
		var alone config.DetectorThresholds
		t.changeTo(&alone)
		if err := checkDetectorThresholds(id, alone); err != nil {
			return err
		}
	}
	return nil
}

func zero[T int | float64](v *T) bool { return v != nil && *v == 0 }

// EffectiveSettings are the settings in force: base with change over it, checked as a whole.
// It changes neither. base may lack its defaults.
func EffectiveSettings(base BehaviourConfig, change BehaviourRuntimeConfig) (BehaviourConfig, error) {
	if err := change.Check(); err != nil {
		return BehaviourConfig{}, err
	}
	s := base // the lists and the map are shared with base until they are cloned here
	s.RateLimits = slices.Clone(base.RateLimits)
	s.ObservedInsteadOfChallenge = slices.Clone(base.ObservedInsteadOfChallenge)
	// Before the rate limits of the dashboard come in: an id that is made from the place
	// in the list stays.
	s.SetDefaults()

	if len(change.PresetLimitModes) > 0 {
		s.PresetLimitModes = maps.Clone(base.PresetLimitModes)
		if s.PresetLimitModes == nil {
			s.PresetLimitModes = map[string]string{}
		}
		maps.Copy(s.PresetLimitModes, change.PresetLimitModes)
	}
	for id, c := range change.Scenarios {
		scenario := s.Scenarios.Get(id)
		if c.Mode != nil {
			scenario.Mode = *c.Mode
			s.ObservedInsteadOfChallenge = slices.DeleteFunc(s.ObservedInsteadOfChallenge, func(old string) bool { return old == id })
		}
		c.Thresholds.changeTo(&scenario.Thresholds)
	}
	for id, c := range change.Distributed.Detectors {
		detector := s.Distributed.Detectors.Get(id)
		setTo(&detector.Mode, c.Mode)
		c.Thresholds.changeTo(&detector.Thresholds)
	}
	s.RateLimits = append(s.RateLimits, change.RateLimits...)
	s.SetDefaults()
	return s, s.Check()
}

func (t ThresholdsChange) changeTo(to *config.Thresholds) {
	setTo(&to.Count, t.Count)
	setTo(&to.WindowS, t.WindowS)
	setTo(&to.SlowCount, t.SlowCount)
	setTo(&to.SlowWindowS, t.SlowWindowS)
	setTo(&to.BaselineFactor, t.BaselineFactor)
}

func (t DetectorThresholdsChange) changeTo(to *config.DetectorThresholds) {
	setTo(&to.Count, t.Count)
	setTo(&to.WindowS, t.WindowS)
	setTo(&to.Factor, t.Factor)
}

// setTo sets v when the change has a value for it.
func setTo[T any](v *T, change *T) {
	if change != nil {
		*v = *change
	}
}

package config

import (
	"cmp"
	"maps"

	"github.com/deutschland-schild/schild/contract/config"
)

// FixedValues are the names of the modes and thresholds a config sets, by the id of the scenario
// or detector: mode, count, window_s, slow_count, slow_window_s, baseline_factor, factor.
type FixedValues map[string][]string

// fixedValues finds them in b before it has its defaults.
func (b *BehaviourConfig) fixedValues() FixedValues {
	fixed := FixedValues{}
	add := func(id, name string, isSet bool) {
		if isSet {
			fixed[id] = append(fixed[id], name)
		}
	}
	for _, id := range config.ScenarioIDs {
		s := b.Scenarios.Get(id)
		t := s.Thresholds
		add(id, "mode", s.Mode != "")
		add(id, "count", t.Count != 0)
		add(id, "window_s", t.WindowS != 0)
		add(id, "slow_count", t.SlowCount != 0)
		add(id, "slow_window_s", t.SlowWindowS != 0)
		add(id, "baseline_factor", t.BaselineFactor != 0)
	}
	for _, id := range config.DetectorIDs {
		d := b.Distributed.Detectors.Get(id)
		add(id, "mode", d.Mode != "")
		add(id, "count", d.Thresholds.Count != 0)
		add(id, "window_s", d.Thresholds.WindowS != 0)
		add(id, "factor", d.Thresholds.Factor != 0)
	}
	return fixed
}

// Fixed are the values nobody can change in the dashboard.
func (b *BehaviourConfig) Fixed() FixedValues { return b.fixed }

// withoutFixed is change without what b sets.
func (b *BehaviourConfig) withoutFixed(change BehaviourRuntimeConfig) BehaviourRuntimeConfig {
	change = change.Clone()
	for id := range b.PresetLimitModes {
		delete(change.PresetLimitModes, id)
	}
	for id, s := range change.Scenarios {
		for _, name := range b.fixed[id] {
			switch name {
			case "mode":
				s.Mode = nil
			case "count":
				s.Thresholds.Count = nil
			case "window_s":
				s.Thresholds.WindowS = nil
			case "slow_count":
				s.Thresholds.SlowCount = nil
			case "slow_window_s":
				s.Thresholds.SlowWindowS = nil
			case "baseline_factor":
				s.Thresholds.BaselineFactor = nil
			}
		}
		change.Scenarios[id] = s
	}
	for id, d := range change.Distributed.Detectors {
		for _, name := range b.fixed[id] {
			switch name {
			case "mode":
				d.Mode = nil
			case "count":
				d.Thresholds.Count = nil
			case "window_s":
				d.Thresholds.WindowS = nil
			case "factor":
				d.Thresholds.Factor = nil
			}
		}
		change.Distributed.Detectors[id] = d
	}
	return change
}

// AsksForFixed reports whether a request of the dashboard is for another value than one b sets. A
// zero threshold asks for nothing.
func (b *BehaviourConfig) AsksForFixed(modes, presetLimitModes map[string]string, scenarios map[string]config.Thresholds, detectors map[string]config.DetectorThresholds) bool {
	for id, mode := range presetLimitModes {
		if own, ok := b.PresetLimitModes[id]; ok && own != mode {
			return true
		}
	}
	asked := map[string]map[string]any{}
	for id, mode := range modes {
		valuesOf(asked, id)["mode"] = mode
	}
	for id, t := range scenarios {
		maps.Copy(valuesOf(asked, id), thresholdValues(t))
	}
	for id, t := range detectors {
		maps.Copy(valuesOf(asked, id), detectorValues(t))
	}
	for id, values := range asked {
		own := b.valuesInForce(id)
		for _, name := range b.fixed[id] {
			if v, ok := values[name]; ok && v != own[name] {
				return true
			}
		}
	}
	return false
}

func valuesOf(asked map[string]map[string]any, id string) map[string]any {
	if asked[id] == nil {
		asked[id] = map[string]any{}
	}
	return asked[id]
}

// valuesInForce are the mode and the thresholds of a scenario or detector in b.
func (b *BehaviourConfig) valuesInForce(id string) map[string]any {
	if d := b.Distributed.Detectors.Get(id); d != nil {
		values := detectorValues(d.Thresholds)
		values["mode"] = d.Mode
		return values
	}
	s := b.Scenarios.Get(id)
	if s == nil {
		return nil
	}
	values := thresholdValues(s.Thresholds)
	values["mode"] = s.Mode
	return values
}

func thresholdValues(t config.Thresholds) map[string]any {
	values := map[string]any{}
	addValue(values, "count", t.Count)
	addValue(values, "window_s", t.WindowS)
	addValue(values, "slow_count", t.SlowCount)
	addValue(values, "slow_window_s", t.SlowWindowS)
	addValue(values, "baseline_factor", t.BaselineFactor)
	return values
}

func detectorValues(t config.DetectorThresholds) map[string]any {
	values := map[string]any{}
	addValue(values, "count", t.Count)
	addValue(values, "window_s", t.WindowS)
	addValue(values, "factor", t.Factor)
	return values
}

func addValue[T cmp.Ordered](values map[string]any, name string, v T) {
	var zero T
	if v != zero {
		values[name] = v
	}
}

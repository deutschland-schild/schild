package internal

import (
	"reflect"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
)

// What a change of the settings leaves in the audit log (contracts/audit.md).

// modesAndThresholds splits {"<id>": {"mode": ..., "thresholds": {...}}}
// into the modes and the thresholds by id, as behaviour.set and
// distributed.set record them.
func modesAndThresholds(v any) (modes, thresholds map[string]any) {
	modes, thresholds = map[string]any{}, map[string]any{}
	for id, x := range audit_log.AsMap(v) {
		m, _ := x.(map[string]any)
		if mode, ok := m["mode"]; ok {
			modes[id] = mode
		}
		if t, ok := m["thresholds"].(map[string]any); ok && len(t) > 0 {
			thresholds[id] = t
		}
	}
	return modes, thresholds
}

// scenarioState is what behaviour.set records of a configuration: the mode
// and the thresholds of every scenario and the modes of the preset limits,
// as they are in force.
func scenarioState(s behaviour.SettingsInForce) map[string]any {
	modes, thresholds := modesAndThresholds(s.Scenarios)
	return map[string]any{"scenarios": modes, "thresholds": thresholds, "preset_limit_modes": s.PresetLimitModes}
}

// detectorState is what distributed.set records.
func detectorState(s behaviour.SettingsInForce) map[string]any {
	modes, thresholds := modesAndThresholds(s.Detectors)
	return map[string]any{"detectors": modes, "thresholds": thresholds}
}

// limitState is what the rate_limit actions record of a limit.
func limitState(l contractconfig.RateLimit) map[string]any {
	m := map[string]any{"route": l.Route, "limit": l.Limit, "window_s": l.Window, "burst": l.Burst, "mode": l.Mode}
	if len(l.Methods) > 0 {
		m["methods"] = l.Methods
	}
	if l.Website != "" {
		m["website"] = l.Website
	}
	if l.Label != "" {
		m["label"] = l.Label
	}
	return m
}

// limitEntries are the entries of a new list of dashboard rate limits: one
// per limit that was added, changed or removed.
func limitEntries(o audit_log.Origin, old, now []contractconfig.RateLimit) []audit_log.AuditEntry {
	byID := func(ls []contractconfig.RateLimit) map[string]contractconfig.RateLimit {
		m := map[string]contractconfig.RateLimit{}
		for _, l := range ls {
			m[l.ID] = l
		}
		return m
	}
	was, is := byID(old), byID(now)
	var out []audit_log.AuditEntry
	add := func(action, id string, before, after any) {
		e := o.Entry(action)
		e.Subject, e.Before, e.After = id, before, after
		e.IfChanged = true
		out = append(out, e)
	}
	for _, l := range now {
		if prev, ok := was[l.ID]; !ok {
			add("rate_limit.add", l.ID, nil, limitState(l))
		} else if !reflect.DeepEqual(limitState(prev), limitState(l)) {
			add("rate_limit.update", l.ID, limitState(prev), limitState(l))
		}
	}
	for _, l := range old {
		if _, ok := is[l.ID]; !ok {
			add("rate_limit.remove", l.ID, limitState(l), nil)
		}
	}
	return out
}

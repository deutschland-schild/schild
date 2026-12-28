package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

const (
	// runtimeConfigKey is the key of BehaviourRuntimeConfig in schild.db, without the
	// rate limits.
	runtimeConfigKey = "behaviour_runtime_config_v1"
	// rateLimitsKey has the rate limits made in the dashboard. It is a list of its own,
	// because the group tells the items of a list apart by their id only when the list is
	// the whole value: so two people who add a limit on two gateways both keep theirs.
	rateLimitsKey = "behaviour_rate_limits_v1"
	// overlayKey is where the core kept these changes before, under "behaviour".
	overlayKey = "settings_overlay_v1"
)

const (
	droppedChangeMsg = "behaviour settings saved in the dashboard no longer fit the config and are NOT applied (scenarios, preset limits, detectors): the config counts. " +
		"Check the settings in the dashboard and save them again, or correct the block behaviour in the Caddyfile and run schild reload"
	droppedLimitsMsg = "rate limits created in the dashboard no longer fit the config and are NOT applied. " +
		"Create them again in the dashboard, or correct the block behaviour in the Caddyfile and run schild reload"
)

// runtimeSettings is what people changed, for all configs of the gateway.
type runtimeSettings struct {
	// mu is held for a change, from the check until it is in force.
	mu     sync.Mutex
	change config.BehaviourRuntimeConfig
	// inForce is the module of the config that runs, nil before the first one. During a
	// reload a call can still reach the module before it: the change is for this one.
	inForce *BehaviourService

	loaded                       bool
	changeDropped, limitsDropped bool
}

// storedSettings is what schild.db holds, as far as it fits a config.
type storedSettings struct {
	change config.BehaviourRuntimeConfig
	// changeErr and limitsErr say why change lacks the settings or the rate limits.
	changeErr, limitsErr error
	// fromOverlay: the settings are from overlayKey.
	fromOverlay bool
}

// readStoredSettings leaves out what does not fit base. The rate limits come first: they are
// kept when only the other changes do not fit.
func readStoredSettings(ctx context.Context, st behaviour.StoredValues, base config.BehaviourConfig) (s storedSettings) {
	var limits []contractconfig.RateLimit
	switch raw, err := st.Get(ctx, rateLimitsKey); {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		s.limitsErr = err
	default:
		if s.limitsErr = json.Unmarshal(raw, &limits); s.limitsErr == nil {
			_, s.limitsErr = base.WithChanges(config.BehaviourRuntimeConfig{RateLimits: limits})
		}
	}
	if s.limitsErr != nil {
		limits = nil
	}
	s.change.RateLimits = limits

	raw, err := st.Get(ctx, runtimeConfigKey)
	if errors.Is(err, store.ErrNotFound) {
		raw, err = changeInOverlay(ctx, st), nil
		s.fromOverlay = len(raw) > 0
	}
	var change config.BehaviourRuntimeConfig
	if err == nil {
		change, err = config.ReadRuntimeConfig(raw, limits)
	}
	if err == nil {
		_, err = base.WithChanges(change)
	}
	if err != nil {
		s.changeErr = err
		return s
	}
	s.change = change
	return s
}

// changeInOverlay is what an older version stored, empty for nothing.
func changeInOverlay(ctx context.Context, st behaviour.StoredValues) json.RawMessage {
	var overlay struct {
		Behaviour json.RawMessage `json:"behaviour"`
	}
	raw, err := st.Get(ctx, overlayKey)
	if err != nil || json.Unmarshal(raw, &overlay) != nil {
		return nil // the core reads it too and says so
	}
	return overlay.Behaviour
}

// loadRuntimeSettings reads schild.db for the first config of the gateway. What does not fit
// it is left out, so that the gateway starts, and the log and the dashboard say so. Called
// with runtime.mu held.
func (m *BehaviourService) loadRuntimeSettings(ctx context.Context) {
	r := &m.runtime
	s := readStoredSettings(ctx, m.store, m.config)
	r.change, r.changeDropped, r.limitsDropped = s.change, s.changeErr != nil, s.limitsErr != nil
	if s.limitsErr != nil {
		m.core.Log.Warn(droppedLimitsMsg, "err", s.limitsErr)
	}
	if s.changeErr != nil {
		m.core.Log.Warn(droppedChangeMsg, "err", s.changeErr)
		return
	}
	if s.fromOverlay {
		raw, err := json.Marshal(s.change)
		if err == nil {
			err = m.store.Put(ctx, runtimeConfigKey, raw)
		}
		if err != nil {
			m.core.Log.Warn("behaviour settings not stored under their new key; the next start tries again", "err", err)
		}
	}
}

func (m *BehaviourService) CheckChangedSettings() error {
	m.runtime.mu.Lock()
	defer m.runtime.mu.Unlock()
	_, err := m.effective(m.runtime.change)
	return err
}

func (m *BehaviourService) effective(change config.BehaviourRuntimeConfig) (config.BehaviourConfig, error) {
	s, err := m.config.WithChanges(change)
	if err != nil {
		return s, fmt.Errorf("the block behaviour of the Caddyfile does not fit the settings made in the dashboard: %w", err)
	}
	return s, nil
}

func (m *BehaviourService) Settings() behaviour.SettingsInForce { return inForce(m.settings.Load()) }

func inForce(s *config.BehaviourConfig) behaviour.SettingsInForce {
	d := &s.Distributed
	limits := make([]contractconfig.RateLimit, 0, len(s.RateLimits))
	for _, l := range s.RateLimits {
		limits = append(limits, l.RateLimit())
	}
	return behaviour.SettingsInForce{Fixed: s.Fixed(), Presets: s.Presets, PresetLimitsMode: s.PresetLimitsMode, PresetLimitModes: s.PresetLimitModes, Scenarios: s.Scenarios.BehaviourScenarios(), RateLimits: limits,
		LearningDays: duration_settings.In(d.Learning, duration_settings.Day), Routes: d.Routes, Detectors: d.Detectors.DistributedDetectors(),
		RouteTighten: d.RouteTighten.RouteTighten(), AccountSlowdown: d.AccountSlowdown.AccountSlowdown(),
		JA4Header: d.JA4Header}
}

func (m *BehaviourService) SettingsDropped() bool {
	m.runtime.mu.Lock()
	defer m.runtime.mu.Unlock()
	return m.runtime.changeDropped || m.runtime.limitsDropped
}

func (m *BehaviourService) DashboardLimits() []contractconfig.RateLimit {
	m.runtime.mu.Lock()
	defer m.runtime.mu.Unlock()
	return slices.Clone(m.runtime.change.RateLimits)
}

func (m *BehaviourService) ChangeScenarios(ctx context.Context, modes map[string]string, thresholds map[string]contractconfig.Thresholds, presetLimitModes map[string]string) error {
	return m.changeSettings(ctx, func(next *config.BehaviourRuntimeConfig) error {
		if m.running().config.AsksForFixed(modes, presetLimitModes, thresholds, nil) {
			return behaviour.ErrSetInConfig
		}
		return next.ChangeScenarios(modes, thresholds, presetLimitModes)
	}, func(was, is behaviour.SettingsInForce) func(audit_log.Origin) []audit_log.AuditEntry {
		return audit_log.One("behaviour.set", "behaviour", "", scenarioState(was), scenarioState(is))
	})
}

func (m *BehaviourService) ChangeDetectors(ctx context.Context, modes map[string]string, thresholds map[string]contractconfig.DetectorThresholds) error {
	return m.changeSettings(ctx, func(next *config.BehaviourRuntimeConfig) error {
		if m.running().config.AsksForFixed(modes, nil, nil, thresholds) {
			return behaviour.ErrSetInConfig
		}
		return next.ChangeDetectors(modes, thresholds)
	}, func(was, is behaviour.SettingsInForce) func(audit_log.Origin) []audit_log.AuditEntry {
		return audit_log.One("distributed.set", "distributed", "", detectorState(was), detectorState(is))
	})
}

// changeSettings stores what change makes of the settings, with its audit entries.
func (m *BehaviourService) changeSettings(ctx context.Context, change func(next *config.BehaviourRuntimeConfig) error,
	entries func(was, is behaviour.SettingsInForce) func(audit_log.Origin) []audit_log.AuditEntry) error {
	r := &m.runtime
	r.mu.Lock()
	defer m.recordSettings(ctx) // after the unlock: the storage asks for the settings
	defer r.mu.Unlock()
	next := r.change.Clone()
	if err := change(&next); err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	err = m.use(next, func(was, is behaviour.SettingsInForce) error {
		return m.audit.Change(ctx, entries(was, is), func(ctx context.Context) error { return m.store.Put(ctx, runtimeConfigKey, raw) })
	})
	if err == nil {
		r.changeDropped = false
	}
	return err
}

func (m *BehaviourService) SetDashboardLimits(ctx context.Context, limits []contractconfig.RateLimit) error {
	r := &m.runtime
	r.mu.Lock()
	defer m.recordSettings(ctx)
	defer r.mu.Unlock()
	next, old := r.change.Clone(), r.change.RateLimits
	next.RateLimits = slices.Clone(limits)
	raw, err := json.Marshal(limits)
	if err != nil {
		return err
	}
	err = m.use(next, func(_, _ behaviour.SettingsInForce) error {
		return m.audit.Change(ctx, func(o audit_log.Origin) []audit_log.AuditEntry { return limitEntries(o, old, limits) },
			func(ctx context.Context) error { return m.store.Put(ctx, rateLimitsKey, raw) })
	})
	if err == nil {
		r.limitsDropped = false
	}
	return err
}

// running is the module whose config is in force. Called with runtime.mu held.
func (m *BehaviourService) running() *BehaviourService {
	if m.runtime.inForce == nil {
		return m
	}
	return m.runtime.inForce
}

// use puts next in force once it fits the config that runs and store has stored it. Called
// with runtime.mu held.
func (m *BehaviourService) use(next config.BehaviourRuntimeConfig, store func(was, is behaviour.SettingsInForce) error) error {
	running := m.running()
	settings, err := running.config.WithChanges(next)
	if err != nil {
		return err
	}
	if err := store(running.Settings(), inForce(&settings)); err != nil {
		return err
	}
	m.runtime.change = next
	running.settings.Store(&settings)
	running.Engine.SetConfig(running.engineConfig())
	m.core.Log.Info("behaviour settings changed", "rate_limits", len(settings.RateLimits), "preset_limit_modes", len(settings.PresetLimitModes))
	return nil
}

var (
	_ behaviour.KeepsSettings                              = (*BehaviourService)(nil)
	_ modules.ChecksChangedSettings                        = (*BehaviourService)(nil)
	_ settings_introspection.ProvidesSettingsIntrospection = (*BehaviourService)(nil)
)

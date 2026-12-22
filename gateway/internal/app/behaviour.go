package app

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// tellSettings hands the settings to the modules of set that prepare them.
// Called with a.mu held, or before anything else runs.
func (a *App) tellSettings(ctx context.Context, set *moduleSet, c *config.Site) {
	take := modules.All[modules.TakesSettings](modules.SchildCore{Services: func() []modules.SchildService { return set.running }})
	if len(take) == 0 {
		return
	}
	s := modules.Settings{Site: c, DashboardLimits: a.dashLimits, InstalledAt: a.InstalledAt(ctx)}
	for _, m := range take {
		m.UseSettings(ctx, s)
	}
}

// behaviourBlocks are the blocks of clients, nil in a build without the module
// schild.behaviour.
func (a *App) behaviourBlocks() modules.Blocks {
	b, _, _ := modules.Find[modules.Blocks](a.core()) // makeModules refuses two
	return b
}

// SetInstalledAt moves the first-start date (tests, migrations) and
// re-applies the behaviour configuration (FEAT-06 learning period).
func (a *App) SetInstalledAt(ctx context.Context, t time.Time) error {
	if err := a.Store.Put(ctx, installedAtKey, []byte(t.UTC().Format(time.RFC3339))); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tellSettings(ctx, a.modules.Load(), a.Config())
	return nil
}

// ApplyDistributed switches FEAT-06 detectors from the dashboard (settings
// overlay, validated like schild.yaml).
func (a *App) ApplyDistributed(ctx context.Context, detectors map[string]string, thresholds map[string]config.DetectorThresholds) (*config.Site, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ov := cloneMap(a.overlay)
	dets := sub(sub(sub(ov, "behaviour"), "distributed"), "detectors")
	for id, mode := range detectors {
		if (&config.DistributedDetectors{}).Get(id) == nil {
			return nil, fmt.Errorf("unknown detector %q", id)
		}
		sub(dets, id)["mode"] = mode
	}
	// FEAT-06: the thresholds of a detector replace what the dashboard set before.
	for id, t := range thresholds {
		if (&config.DistributedDetectors{}).Get(id) == nil {
			return nil, fmt.Errorf("unknown detector %q", id)
		}
		if t == (config.DetectorThresholds{}) {
			delete(sub(dets, id), "thresholds")
			continue
		}
		b, _ := json.Marshal(t)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		sub(dets, id)["thresholds"] = m
	}
	return a.commit(ctx, ov, a.dashLimits, false, func(o auditlog.Origin, prev, next *config.Site) []auditlog.Entry {
		return one("distributed.set", "distributed", "", distributedState(prev), distributedState(next))(o)
	})
}

// DashboardLimits returns the rate limits created in the dashboard.
func (a *App) DashboardLimits() []config.RateLimit {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]config.RateLimit(nil), a.dashLimits...)
}

// InstalledAt is the first start of this data directory.
func (a *App) InstalledAt(ctx context.Context) time.Time {
	raw, err := a.Store.Get(ctx, installedAtKey)
	if err != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, string(raw))
	return t
}

// ApplyBehaviour changes scenario modes, scenario thresholds and the modes of
// preset limits (by id, FEAT-05) from the dashboard (settings overlay, validated like
// schild.yaml). The thresholds of a scenario replace what the dashboard set
// before (FEAT-05): zero fields fall back to schild.yaml or the built-in default.
func (a *App) ApplyBehaviour(ctx context.Context, scenarios map[string]string, thresholds map[string]config.Thresholds, presetLimitModes map[string]string) (*config.Site, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ov := cloneMap(a.overlay)
	beh := sub(ov, "behaviour")
	for id, mode := range scenarios {
		if (&config.BehaviourScenarios{}).Get(id) == nil {
			return nil, fmt.Errorf("unknown scenario %q", id)
		}
		sub(sub(beh, "scenarios"), id)["mode"] = mode
	}
	for id, t := range thresholds {
		if (&config.BehaviourScenarios{}).Get(id) == nil {
			return nil, fmt.Errorf("unknown scenario %q", id)
		}
		sc := sub(sub(beh, "scenarios"), id)
		if t == (config.Thresholds{}) {
			delete(sc, "thresholds")
			continue
		}
		b, _ := json.Marshal(t)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		sc["thresholds"] = m
	}
	for id, mode := range presetLimitModes {
		sub(beh, "preset_limit_modes")[id] = mode
	}
	return a.commit(ctx, ov, a.dashLimits, false, func(o auditlog.Origin, prev, next *config.Site) []auditlog.Entry {
		return one("behaviour.set", "behaviour", "", behaviourState(prev), behaviourState(next))(o)
	})
}

// SetDashboardLimits replaces the rate limits created in the dashboard after
// validating them together with schild.yaml.
func (a *App) SetDashboardLimits(ctx context.Context, limits []config.RateLimit) (*config.Site, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := append([]config.RateLimit(nil), a.dashLimits...)
	return a.commit(ctx, a.overlay, limits, true, func(o auditlog.Origin, _, _ *config.Site) []auditlog.Entry {
		return limitEntries(o, old, limits)
	})
}

// commit validates overlay and dashboard limits, persists and applies them.
// Caller holds a.mu. audit builds the entries of the change from the
// configuration before and after; they are written with the value.
func (a *App) commit(ctx context.Context, ov map[string]any, dash []config.RateLimit, limitsChanged bool, audit func(o auditlog.Origin, prev, next *config.Site) []auditlog.Entry) (*config.Site, error) {
	next, err := a.mergedWith(ov, dash)
	if err != nil {
		return nil, err
	}
	was := a.Config()
	entries := func(o auditlog.Origin) []auditlog.Entry { return audit(o, was, next) }
	if limitsChanged {
		b, _ := json.Marshal(dash)
		if err := a.putAudited(ctx, dashLimitsKey, b, entries); err != nil {
			return nil, err
		}
		a.dashLimits = append([]config.RateLimit(nil), dash...)
		a.droppedLimits.Store(false)
	} else {
		b, _ := json.Marshal(ov)
		if err := a.putAudited(ctx, overlayKey, b, entries); err != nil {
			return nil, err
		}
		a.overlay = ov
		a.droppedOverlay.Store(false)
	}
	prev := a.Config()
	a.cfg.Store(next)
	a.applyRuntime(ctx, prev, next)
	a.log.Info("behaviour settings changed in the dashboard", "rate_limits", len(next.Behaviour.RateLimits), "preset_limit_modes", len(next.Behaviour.PresetLimitModes))
	return next, nil
}

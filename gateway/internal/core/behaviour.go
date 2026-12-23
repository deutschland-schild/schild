package core

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// tellSettings hands the settings to the modules of set that prepare them.
// Called with a.mu held, or before anything else runs.
func (gw *Gateway) tellSettings(ctx context.Context, set *moduleSet, c *config.Site) {
	take := modules.All[modules.TakesSettings](modules.SchildCore{Services: func() []modules.SchildService { return set.running }})
	if len(take) == 0 {
		return
	}
	s := modules.Settings{Site: c, BehaviourChange: gw.storedBehaviour().Change, DashboardLimits: gw.dashLimits, InstalledAt: gw.InstalledAt(ctx)}
	for _, m := range take {
		m.UseSettings(ctx, s)
	}
}

// SetInstalledAt moves the first-start date (tests, migrations) and
// re-applies the behaviour configuration (FEAT-06 learning period).
func (gw *Gateway) SetInstalledAt(ctx context.Context, t time.Time) error {
	if err := gw.Store.Put(ctx, installedAtKey, []byte(t.UTC().Format(time.RFC3339))); err != nil {
		return err
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	gw.tellSettings(ctx, gw.modules.Load(), gw.Config())
	return nil
}

// ApplyDistributed switches FEAT-06 detectors from the dashboard (settings
// overlay, validated like schild.yaml).
func (gw *Gateway) ApplyDistributed(ctx context.Context, detectors map[string]string, thresholds map[string]config.DetectorThresholds) (*config.Site, error) {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	ov := cloneMap(gw.overlay)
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
	return gw.commit(ctx, ov, gw.dashLimits, false, func(o auditlog.Origin, prev, next behaviour.SettingsInForce) []auditlog.Entry {
		return one("distributed.set", "distributed", "", distributedState(prev), distributedState(next))(o)
	})
}

// DashboardLimits returns the rate limits created in the dashboard.
func (gw *Gateway) DashboardLimits() []config.RateLimit {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	return append([]config.RateLimit(nil), gw.dashLimits...)
}

// InstalledAt is the first start of this data directory.
func (gw *Gateway) InstalledAt(ctx context.Context) time.Time {
	raw, err := gw.Store.Get(ctx, installedAtKey)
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
func (gw *Gateway) ApplyBehaviour(ctx context.Context, scenarios map[string]string, thresholds map[string]config.Thresholds, presetLimitModes map[string]string) (*config.Site, error) {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	ov := cloneMap(gw.overlay)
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
	return gw.commit(ctx, ov, gw.dashLimits, false, func(o auditlog.Origin, prev, next behaviour.SettingsInForce) []auditlog.Entry {
		return one("behaviour.set", "behaviour", "", behaviourState(prev), behaviourState(next))(o)
	})
}

// SetDashboardLimits replaces the rate limits created in the dashboard after
// validating them together with schild.yaml.
func (gw *Gateway) SetDashboardLimits(ctx context.Context, limits []config.RateLimit) (*config.Site, error) {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	old := append([]config.RateLimit(nil), gw.dashLimits...)
	return gw.commit(ctx, gw.overlay, limits, true, func(o auditlog.Origin, _, _ behaviour.SettingsInForce) []auditlog.Entry {
		return limitEntries(o, old, limits)
	})
}

// commit validates overlay and dashboard limits, persists and applies them.
// Caller holds a.mu. audit builds the entries of the change from the
// configuration before and after; they are written with the value.
func (gw *Gateway) commit(ctx context.Context, ov map[string]any, dash []config.RateLimit, limitsChanged bool, audit func(o auditlog.Origin, prev, next behaviour.SettingsInForce) []auditlog.Entry) (*config.Site, error) {
	next, err := gw.mergedWith(ov, dash)
	if err != nil {
		return nil, err
	}
	b := gw.modules.Load().behaviour()
	if b == nil {
		return nil, errNoBehaviour
	}
	was, err := b.MergeSettings(gw.storedBehaviour())
	if err != nil {
		return nil, err
	}
	is, err := b.MergeSettings(storedBehaviourOf(ov, dash))
	if err != nil {
		return nil, err
	}
	entries := func(o auditlog.Origin) []auditlog.Entry { return audit(o, was, is) }
	if limitsChanged {
		b, _ := json.Marshal(dash)
		if err := gw.putAudited(ctx, dashLimitsKey, b, entries); err != nil {
			return nil, err
		}
		gw.dashLimits = append([]config.RateLimit(nil), dash...)
		gw.droppedLimits.Store(false)
	} else {
		b, _ := json.Marshal(ov)
		if err := gw.putAudited(ctx, overlayKey, b, entries); err != nil {
			return nil, err
		}
		gw.overlay = ov
		gw.droppedOverlay.Store(false)
	}
	prev := gw.Config()
	gw.cfg.Store(next)
	gw.applyRuntime(ctx, prev, next)
	gw.log.Info("behaviour settings changed in the dashboard", "rate_limits", len(is.RateLimits), "preset_limit_modes", len(is.PresetLimitModes))
	return next, nil
}

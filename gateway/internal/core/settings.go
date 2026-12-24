package core

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
)

// Apply validates and applies a settings patch from the dashboard.
func (gw *Gateway) Apply(ctx context.Context, p modules.SettingsPatch) (*config.Site, error) {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if p.Retention == nil {
		return gw.Config(), nil
	}
	next, err := gw.changeRetention(ctx, func(file retention.RetentionConfig) error {
		return gw.retentionRuntime.Change(ctx, gw.Audit, file, *p.Retention)
	})
	if err != nil {
		return nil, err
	}
	gw.log.Info("settings changed in the dashboard")
	return next, nil
}

// takeRetention takes over what another gateway of the group changed.
func (gw *Gateway) takeRetention(ctx context.Context, old, value []byte) error {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	_, err := gw.changeRetention(ctx, func(retention.RetentionConfig) error {
		return gw.retentionRuntime.TakeFromGroup(ctx, old, value)
	})
	return err
}

// changeRetention runs change, which gets the values of the config file, and puts its
// result in force. The caller holds gw.mu.
func (gw *Gateway) changeRetention(ctx context.Context, change func(file retention.RetentionConfig) error) (*config.Site, error) {
	site, err := siteOf(gw.base)
	if err != nil {
		return nil, err
	}
	if err := change(retention.RetentionConfig(site.Retention)); err != nil {
		return nil, err
	}
	prev := gw.Config()
	next := *prev
	next.Retention = site.Retention
	gw.useRuntimeRetention(&next)
	gw.cfg.Store(&next)
	gw.applyRuntime(ctx, prev, &next)
	return &next, nil
}

// useRuntimeRetention puts what people changed of the retention on top of site, which
// has the values of the config file. The caller holds gw.mu.
func (gw *Gateway) useRuntimeRetention(site *config.Site) {
	site.Retention = config.Retention(gw.retentionRuntime.EffectiveConfig(retention.RetentionConfig(site.Retention)))
}

func (gw *Gateway) applyRuntime(ctx context.Context, prev, next *config.Site) {
	gw.useSite(ctx, next)
	gw.logConfigChange(ctx, time.Now().UTC(), prev.Mode, next)
}

func (gw *Gateway) useSite(ctx context.Context, next *config.Site) {
	s := gw.Gate.Settings()
	s.Mode = next.Mode
	gw.Gate.SetSettings(s)
	gw.Gate.SetWaitingPage(next.WaitingPage.On())
	gw.tellSettings(ctx, gw.modules.Load(), next)
	if err := gw.applyComponents(ctx, next); err != nil {
		gw.log.Warn("apply component config", "err", err)
	}
}

// evalLimits reads the WAF evaluation slots:
// waf.max_concurrent_evals and waf.queue_wait_ms of schild.yaml (v0.4
// addendum, FEAT-11, FEAT-13), overridden by the test lab's environment variables
// SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS, which win. Release
// builds never read them (ADR-0012). Neither sets the expensive slots: the gate
// derives them (config.ExpensiveEvalSlots).
func evalLimits(cfg *config.Site, getenv func(string) string, release bool) (gate.EvalLimits, error) {
	var l gate.EvalLimits
	if cfg != nil {
		l.MaxConcurrent = cfg.WAF.MaxConcurrentEvals
		l.QueueWait = time.Duration(cfg.WAF.QueueWaitMS) * time.Millisecond
	}
	if release {
		return l, nil
	}
	env, err := evalLimitsFromEnv(getenv)
	if err != nil {
		return l, err
	}
	if env.MaxConcurrent > 0 {
		// At least MinEvalSlots like the key; the gate caps the expensive
		// slots at config.ExpensiveEvalSlots of this count, so the override
		// cannot take the reserved slots (ADR-0014 amendment 2026-10-29).
		l.MaxConcurrent = max(env.MaxConcurrent, config.MinEvalSlots)
	}
	if env.QueueWait > 0 {
		l.QueueWait = env.QueueWait
	}
	return l, nil
}

// evalLimitsFromEnv reads the test lab overrides SCHILD_WAF_MAX_EVALS
// (evaluations at once) and SCHILD_WAF_QUEUE_WAIT_MS (longest wait for a
// free slot before 503).
func evalLimitsFromEnv(getenv func(string) string) (gate.EvalLimits, error) {
	var l gate.EvalLimits
	if v := getenv("SCHILD_WAF_MAX_EVALS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1024 {
			return l, fmt.Errorf("SCHILD_WAF_MAX_EVALS: want 1..1024, got %q", v)
		}
		l.MaxConcurrent = n
	}
	if v := getenv("SCHILD_WAF_QUEUE_WAIT_MS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10000 {
			return l, fmt.Errorf("SCHILD_WAF_QUEUE_WAIT_MS: want 1..10000, got %q", v)
		}
		l.QueueWait = time.Duration(n) * time.Millisecond
	}
	return l, nil
}

package impl

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/keys"
	waf_config "github.com/deutschland-schild/schild/gateway/internal/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
)

// setEvaluationLimits sets how long an inspection may take and how many run at once, from
// the settings and the memory limit of the process, 0 without one. A reload changes none of
// them.
func (s *WAFState) setEvaluationLimits(settings waf_config.WAFConfig, memoryLimit int64) error {
	log := s.core.Log
	limits, err := evalLimits(settings, os.Getenv, keys.Release)
	if err != nil {
		return err
	}
	if keys.Release && (os.Getenv("SCHILD_WAF_MAX_EVALS") != "" || os.Getenv("SCHILD_WAF_QUEUE_WAIT_MS") != "") {
		log.Warn("SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS are test lab switches and are ignored in release builds; set waf.max_concurrent_evals and waf.queue_wait_ms in the Caddyfile")
	}
	limits.MemBudget = evalBudget(memoryLimit, request_inspection.DefaultMemBudget)
	s.inspector.SetTimeout(time.Duration(settings.EvalTimeoutMS) * time.Millisecond)
	s.inspector.SetEvalLimits(limits)
	inForce := s.inspector.EvalLimits()
	log.Info("waf evaluation slots", "max_concurrent", inForce.MaxConcurrent, "max_heavy", inForce.MaxHeavy, "per_client", inForce.PerClient, "net_share", config.NetEvalShare(inForce.MaxHeavy),
		"queue_wait", inForce.QueueWait, "mem_budget_mib", inForce.MemBudget>>20)
	return nil
}

// evalBudget is the memory budget for expensive evaluations: half of the
// limit, at least 64 MiB; def without a limit.
func evalBudget(limit, def int64) int64 {
	if limit <= 0 {
		return def
	}
	return max(limit/2, 64<<20)
}

// evalLimits reads the WAF evaluation slots:
// waf.max_concurrent_evals and waf.queue_wait_ms of the Caddyfile (v0.4
// addendum, FEAT-11, FEAT-13), overridden by the test lab's environment variables
// SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS, which win. Release
// builds never read them (ADR-0012). Neither sets the expensive slots: the
// inspector derives them (config.ExpensiveEvalSlots).
func evalLimits(settings waf_config.WAFConfig, getenv func(string) string, release bool) (request_inspection.EvalLimits, error) {
	var l request_inspection.EvalLimits
	l.MaxConcurrent = settings.MaxConcurrentEvals
	l.QueueWait = time.Duration(settings.QueueWaitMS) * time.Millisecond
	if release {
		return l, nil
	}
	env, err := evalLimitsFromEnv(getenv)
	if err != nil {
		return l, err
	}
	if env.MaxConcurrent > 0 {
		// At least MinEvalSlots like the key; the inspector caps the expensive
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
func evalLimitsFromEnv(getenv func(string) string) (request_inspection.EvalLimits, error) {
	var l request_inspection.EvalLimits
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

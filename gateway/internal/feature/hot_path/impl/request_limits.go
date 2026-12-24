package impl

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
)

// bodyLimits resolves the body and waiting-request limits from the config and the memory
// limit, and logs them.
func bodyLimits(cfg *config.Site, mem memlimit.Result, log *slog.Logger) (bodylimit.Limits, bodylimit.RequestLimits) {
	bodyLimits := bodylimit.Limits{MaxPerClient: cfg.WAF.Body.MaxPerClient, MaxPerNetwork: cfg.WAF.Body.MaxPerNetwork,
		MaxInFlight: bodylimit.InFlightLimit(cfg.WAF.Body.MaxInFlight, bodyMemory(mem)), MaxInFlightBytes: cfg.WAF.Body.MaxInFlightBytes,
		MaxWaitingBytesPerClient: cfg.WAF.Body.MaxWaitingBytesPerClient, MaxWaitingBytesPerNetwork: cfg.WAF.Body.MaxWaitingBytesPerNetwork,
		MaxWaitingBytes:  bodylimit.WaitingLimit(cfg.WAF.Body.MaxWaitingBytes, bodyMemory(mem)),
		MaxLargeInFlight: bodylimit.LargeInFlightLimit(cfg.WAF.Body.MaxLargeInFlight, bodyMemory(mem))}
	log.Info("request body limits", "per_client", bodyLimits.MaxPerClient, "per_network", bodyLimits.MaxPerNetwork, "in_flight", bodyLimits.MaxInFlight, "large_in_flight", bodyLimits.MaxLargeInFlight,
		"in_flight_mib", bodyLimits.MaxInFlightBytes>>20, "waiting_mib", bodyLimits.MaxWaitingBytes>>20, "raw_kib", cfg.WAF.RawBodyLimitBytes>>10)
	requestLimits := bodylimit.RequestLimits{MaxPerClient: cfg.WAF.Requests.MaxWaitingPerClient, MaxPerNetwork: cfg.WAF.Requests.MaxWaitingPerNetwork,
		Max: bodylimit.RequestLimit(cfg.WAF.Requests.MaxWaiting, bodyMemory(mem))}
	log.Info("waiting request limits", "per_client", requestLimits.MaxPerClient, "per_network", requestLimits.MaxPerNetwork, "gateway", requestLimits.Max)
	return bodyLimits, requestLimits
}

// setEvaluationLimits sets the evaluation slots of the gate from the config and the memory
// limit.
func setEvaluationLimits(g *gate.Gate, cfg *config.Site, mem memlimit.Result, log *slog.Logger) error {
	evalLimits, err := evalLimits(cfg, os.Getenv, keys.Release)
	if err != nil {
		return err
	}
	if keys.Release && (os.Getenv("SCHILD_WAF_MAX_EVALS") != "" || os.Getenv("SCHILD_WAF_QUEUE_WAIT_MS") != "") {
		log.Warn("SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS are test lab switches and are ignored in release builds; set waf.max_concurrent_evals and waf.queue_wait_ms in schild.yaml")
	}
	evalLimits.MemBudget = memlimit.EvalBudget(mem, gate.DefaultMemBudget)
	g.SetEvalLimits(evalLimits)
	lim := g.EvalLimits()
	log.Info("waf evaluation slots", "max_concurrent", lim.MaxConcurrent, "max_heavy", lim.MaxHeavy, "per_client", lim.PerClient, "net_share", config.NetEvalShare(lim.MaxHeavy),
		"queue_wait", lim.QueueWait, "mem_budget_mib", lim.MemBudget>>20)
	return nil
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

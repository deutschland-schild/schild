package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// The phase helpers of New, in the order it calls them. Wiring stays
// explicit (no init()); each phase only fills the fields of Gateway that the
// phases after it read.

// openStore prepares the data directory, opens the store and returns the
// configuration with the stored dashboard rate limits and settings overlay
// applied. It also records the installation time when it is missing.
func (gw *Gateway) openStore(ctx context.Context, cfg *config.Site) (*config.Site, error) {
	if gw.opts.BodyTemp {
		n, err := PrepareBodyTemp(gw.dataDir)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			gw.log.Info("removed temp files of request bodies from an earlier process", "files", n)
		}
	}
	var err error
	gw.Store, err = store.OpenMigrate(filepath.Join(gw.dataDir, "schild.db"), gw.log)
	if err != nil {
		return nil, fmt.Errorf("open store in %s: %w", gw.dataDir, err)
	}
	gw.retentionRuntime = retention.LoadRuntimeConfig(ctx, gw.Store, gw.log)
	gw.useRuntimeRetention(cfg)
	// Rate limits created in the dashboard (FEAT-05).
	if raw, err := gw.Store.Get(ctx, dashLimitsKey); err == nil {
		var ls []config.RateLimit
		if json.Unmarshal(raw, &ls) == nil {
			gw.dashLimits = ls
		}
	}
	if len(gw.dashLimits) > 0 {
		if merged, err := gw.merged(map[string]any{}); err == nil {
			cfg = merged
		} else {
			gw.log.Warn(droppedLimitsMsg, "err", err)
			gw.dashLimits = nil
			gw.droppedLimits.Store(true)
		}
	}
	if _, err := gw.Store.Get(ctx, installedAtKey); err != nil {
		_ = gw.Store.Put(ctx, installedAtKey, []byte(time.Now().UTC().Format(time.RFC3339)))
	}
	// Settings changed in the dashboard are kept in an overlay in the data
	// directory (schild.yaml is often mounted read-only) and validated with
	// the same contract validator as the file.
	if raw, err := gw.Store.Get(ctx, overlayKey); err == nil {
		var ov map[string]any
		if json.Unmarshal(raw, &ov) == nil {
			if merged, err := gw.merged(ov); err == nil {
				cfg, gw.overlay = merged, ov
			} else {
				gw.log.Warn(droppedOverlayMsg, "err", err)
				gw.droppedOverlay.Store(true)
			}
		}
	}
	return cfg, nil
}

// prepareServices warns about the effective configuration and opens the
// services every later phase reports to: metrics, the cluster node, the
// audit log, the retention, the event log and the website registry.
func (gw *Gateway) prepareServices(ctx context.Context, cfg *config.Site) error {
	if cfg.Profile == "test" {
		gw.log.Warn("TEST PROFILE: nothing is blocked, every source only records what it would block. Never use this outside the test lab or the live test on own projects.")
	}
	for _, w := range cfg.Warnings() {
		gw.log.Warn(w)
	}
	gw.Metrics = metrics.New()
	// Before the event log and the engine: both take from the group.
	if err := gw.joinGroup(cfg); err != nil {
		return err
	}
	// After it joined its group: an entry names the node as its events do.
	if err := gw.openAudit(ctx, cfg); err != nil {
		return err
	}
	gw.Retention = retention.NewRetention(gw.Store, gw.Audit, func() retention.RetentionConfig { return retention.RetentionConfig(gw.Config().Retention) }, gw.log)
	gw.Events = eventlog.New(gw.Store, gw.eventNode(cfg), gw.Metrics, gw.log)
	gw.Sites = sites.NewRegistry(gw.websitesView(cfg))
	if left := websiteSettingsLeft(cfg, gw.Sites.View()); len(left) > 0 {
		gw.log.Warn("schild.yaml has settings under websites for an id that no website has; they apply to no website. A website is named by the first host of its block", "ids", strings.Join(left, ", "))
	}
	gw.Events.Sites = gw.Sites
	// Test lab evaluation: mirror local events as an NDJSON file for the
	// evaluator. Never in release builds (the file is outside retention).
	if dir := os.Getenv("SCHILD_EVENTS_NDJSON_DIR"); dir != "" {
		if keys.Release {
			gw.log.Warn("SCHILD_EVENTS_NDJSON_DIR is ignored in release builds")
		} else if m, err := eventlog.OpenNDJSONMirror(dir, 256<<20, gw.log); err != nil {
			gw.log.Error("event NDJSON mirror not opened", "dir", dir, "err", err)
		} else {
			gw.Events.Mirror = m
			gw.mirror = m
			gw.log.Warn("TEST LAB: local events are mirrored as NDJSON (full IPs, outside retention)", "dir", dir)
		}
	}
	return nil
}

// buildEngines wires the request path: client address resolver, memory and
// body limits, the gate, its evaluation limits and the behaviour engine.
func (gw *Gateway) buildEngines(ctx context.Context, cfg *config.Site) error {
	resolver, err := gw.newGateEnv(cfg)
	if err != nil {
		return err
	}
	mem := memlimit.Apply()
	gw.mem = mem
	gw.log.Info("go memory limit", "limit_mib", mem.Limit>>20, "source", mem.Source, "total_mib", mem.Total>>20,
		"rule", mem.Rule, "headroom_mib", max(mem.Total-mem.Limit, 0)>>20)
	bodyLimits, requestLimits := gw.logBodyLimits(cfg, mem)
	gw.Conns = gw.newConnLimiter(cfg, resolver, requestLimits)
	gw.Gate = gate.New(gate.Settings{Mode: cfg.Mode, Limits: waf.Limits{Body: int64(cfg.WAF.RequestBodyLimitBytes), Raw: cfg.WAF.RawBodyLimitBytes, Args: waf.DefaultLimits.Args, JSONDepth: waf.DefaultLimits.JSONDepth},
		Body: bodyLimits, Requests: requestLimits, EvalTimeout: time.Duration(cfg.WAF.EvalTimeoutMS) * time.Millisecond, Resolver: resolver})
	if err := gw.applyEvalLimits(cfg, mem); err != nil {
		return err
	}
	gw.Gate.RulesOff = func() bool { return len(rulesOn(gw.Config())) == 0 }
	gw.Gate.Events = gw.Events
	gw.Gate.Metrics = gw.Metrics
	gw.Gate.Log = gw.log
	gw.Gate.Counters = gate.NewCounters()
	gw.Gate.Summary = gw.addSummary
	gw.Gate.Sites = gw.Sites
	gw.Gate.SetWaitingPage(cfg.WaitingPage.On()) // FEAT-03
	return nil
}

// newGateEnv sets up the client address resolver the gate and the connection
// limiter share.
func (gw *Gateway) newGateEnv(cfg *config.Site) (*clientip.Resolver, error) {
	resolver, err := clientip.New(cfg.Ingress.TrustedProxies, cfg.Ingress.ClientIPHeaders)
	if err != nil {
		return nil, err
	}
	if broad := resolver.TooBroad(); len(broad) > 0 {
		// G5, FEAT-01: a too broad trusted proxy list would let anybody pick the
		// client address, so forwarding headers are ignored and every client
		// counts as its TCP peer until it is fixed.
		gw.proxiesTooBroad = true
		gw.log.Error("ingress.trusted_proxies is too broad: forwarding headers are ignored, every client counts as its TCP peer", "ranges", strings.Join(broad, ","))
	}
	return resolver, nil
}

// logBodyLimits resolves the body and waiting-request limits from the
// config and the memory limit, and logs them.
func (gw *Gateway) logBodyLimits(cfg *config.Site, mem memlimit.Result) (bodylimit.Limits, bodylimit.RequestLimits) {
	bodyLimits := bodylimit.Limits{MaxPerClient: cfg.WAF.Body.MaxPerClient, MaxPerNetwork: cfg.WAF.Body.MaxPerNetwork,
		MaxInFlight: bodylimit.InFlightLimit(cfg.WAF.Body.MaxInFlight, bodyMemory(mem)), MaxInFlightBytes: cfg.WAF.Body.MaxInFlightBytes,
		MaxWaitingBytesPerClient: cfg.WAF.Body.MaxWaitingBytesPerClient, MaxWaitingBytesPerNetwork: cfg.WAF.Body.MaxWaitingBytesPerNetwork,
		MaxWaitingBytes:  bodylimit.WaitingLimit(cfg.WAF.Body.MaxWaitingBytes, bodyMemory(mem)),
		MaxLargeInFlight: bodylimit.LargeInFlightLimit(cfg.WAF.Body.MaxLargeInFlight, bodyMemory(mem))}
	gw.log.Info("request body limits", "per_client", bodyLimits.MaxPerClient, "per_network", bodyLimits.MaxPerNetwork, "in_flight", bodyLimits.MaxInFlight, "large_in_flight", bodyLimits.MaxLargeInFlight,
		"in_flight_mib", bodyLimits.MaxInFlightBytes>>20, "waiting_mib", bodyLimits.MaxWaitingBytes>>20, "raw_kib", cfg.WAF.RawBodyLimitBytes>>10)
	requestLimits := bodylimit.RequestLimits{MaxPerClient: cfg.WAF.Requests.MaxWaitingPerClient, MaxPerNetwork: cfg.WAF.Requests.MaxWaitingPerNetwork,
		Max: bodylimit.RequestLimit(cfg.WAF.Requests.MaxWaiting, bodyMemory(mem))}
	gw.log.Info("waiting request limits", "per_client", requestLimits.MaxPerClient, "per_network", requestLimits.MaxPerNetwork, "gateway", requestLimits.Max)
	return bodyLimits, requestLimits
}

// applyEvalLimits sets the evaluation slots of the gate from the config and
// the memory limit.
func (gw *Gateway) applyEvalLimits(cfg *config.Site, mem memlimit.Result) error {
	evalLimits, err := evalLimits(cfg, os.Getenv, keys.Release)
	if err != nil {
		return err
	}
	if keys.Release && (os.Getenv("SCHILD_WAF_MAX_EVALS") != "" || os.Getenv("SCHILD_WAF_QUEUE_WAIT_MS") != "") {
		gw.log.Warn("SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS are test lab switches and are ignored in release builds; set waf.max_concurrent_evals and waf.queue_wait_ms in schild.yaml")
	}
	evalLimits.MemBudget = memlimit.EvalBudget(mem, gate.DefaultMemBudget)
	gw.Gate.SetEvalLimits(evalLimits)
	lim := gw.Gate.EvalLimits()
	gw.log.Info("waf evaluation slots", "max_concurrent", lim.MaxConcurrent, "max_heavy", lim.MaxHeavy, "per_client", lim.PerClient, "net_share", config.NetEvalShare(lim.MaxHeavy),
		"queue_wait", lim.QueueWait, "mem_budget_mib", lim.MemBudget>>20)
	return nil
}

// openStored loads the rule exceptions and the stored releases, and creates the
// first-run setup code when no user exists yet.
func (gw *Gateway) openStored(ctx context.Context) error {
	if _, err := gw.loadRuleExceptions(context.Background()); err != nil {
		return err
	}
	if xs, err := gw.Store.ActiveExceptions(ctx, time.Now()); err == nil {
		gw.Gate.Exceptions.Load(xs)
	}
	gw.setupCode = dashboard_access.NewSetupCodeState(ctx, gw.Store)
	return nil
}

// wireManagement makes the modules and puts them to work.
func (gw *Gateway) wireManagement(ctx context.Context, cfg *config.Site) error {
	set, err := gw.makeModules(ctx, gw.opts.Modules, nil)
	if err != nil {
		return err
	}
	gw.useModules(ctx, set)
	gw.showMonitoring(set)
	localRules := ""
	if set.rules != nil {
		localRules = set.rules.LocalText()
	}
	gw.logConfigChange(ctx, gw.started, "", cfg)
	gw.auditConfigApplied(ctx, cfg)
	// The port of the mesh is held from here on.
	if g := gw.Group(); g != nil {
		if err := g.Open(gw.forGroup()); err != nil {
			return err
		}
	}
	gw.setConfigHash(localRules)
	// Once: a reload replaces the modules these ask. Nothing is written or
	// served before Start.
	gw.Events.OnWritten = gw.eventsWritten
	return nil
}

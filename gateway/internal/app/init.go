package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/webui"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// The phase helpers of New, in the order it calls them. Wiring stays
// explicit (no init()); each phase only fills the fields of App that the
// phases after it read.

// openStore prepares the data directory, opens the store and returns the
// configuration with the stored dashboard rate limits and settings overlay
// applied. It also records the installation time when it is missing.
func (a *App) openStore(ctx context.Context, cfg *config.Site) (*config.Site, error) {
	if a.opts.BodyTemp {
		n, err := PrepareBodyTemp(a.dataDir)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			a.log.Info("removed temp files of request bodies from an earlier process", "files", n)
		}
	}
	var err error
	a.Store, err = store.OpenMigrate(filepath.Join(a.dataDir, "schild.db"), a.log)
	if err != nil {
		return nil, fmt.Errorf("open store in %s: %w", a.dataDir, err)
	}
	// Rate limits created in the dashboard (FEAT-05).
	if raw, err := a.Store.Get(ctx, dashLimitsKey); err == nil {
		var ls []config.RateLimit
		if json.Unmarshal(raw, &ls) == nil {
			a.dashLimits = ls
		}
	}
	if len(a.dashLimits) > 0 {
		if merged, err := a.merged(map[string]any{}); err == nil {
			cfg = merged
		} else {
			a.log.Warn(droppedLimitsMsg, "err", err)
			a.dashLimits = nil
			a.droppedLimits.Store(true)
		}
	}
	if _, err := a.Store.Get(ctx, installedAtKey); err != nil {
		_ = a.Store.Put(ctx, installedAtKey, []byte(time.Now().UTC().Format(time.RFC3339)))
	}
	// Settings changed in the dashboard are kept in an overlay in the data
	// directory (schild.yaml is often mounted read-only) and validated with
	// the same contract validator as the file.
	if raw, err := a.Store.Get(ctx, overlayKey); err == nil {
		var ov map[string]any
		if json.Unmarshal(raw, &ov) == nil {
			if merged, err := a.merged(ov); err == nil {
				cfg, a.overlay = merged, ov
			} else {
				a.log.Warn(droppedOverlayMsg, "err", err)
				a.droppedOverlay.Store(true)
			}
		}
	}
	return cfg, nil
}

// prepareServices warns about the effective configuration and opens the
// services every later phase reports to: metrics, the cluster node, the
// audit log, the event log and the website registry.
func (a *App) prepareServices(ctx context.Context, cfg *config.Site) error {
	if cfg.Profile == "test" {
		a.log.Warn("TEST PROFILE: nothing is blocked, every source only records what it would block. Never use this outside the test lab or the live test on own projects.")
	}
	for _, w := range cfg.Warnings() {
		a.log.Warn(w)
	}
	a.Metrics = metrics.New()
	// Before the event log and the engine: both take from the group.
	if err := a.prepareCluster(cfg); err != nil {
		return err
	}
	// After the cluster is prepared: an entry names the node as its events do.
	if err := a.openAudit(ctx, cfg); err != nil {
		return err
	}
	a.Events = eventlog.New(a.Store, a.eventNode(cfg), a.Metrics, a.log)
	a.Sites = sites.NewRegistry(a.websitesView(cfg))
	if left := websiteSettingsLeft(cfg, a.Sites.View()); len(left) > 0 {
		a.log.Warn("schild.yaml has settings under websites for an id that no website has; they apply to no website. A website is named by the first host of its block", "ids", strings.Join(left, ", "))
	}
	a.Events.Sites = a.Sites
	if cfg.Export.Enabled() {
		exp, err := export.New(cfg.Export, a.eventNode(cfg), a.Metrics, a.log)
		if err != nil {
			return err
		}
		a.Exporter = exp
		a.Events.OnWritten = exp.EmitEvents
	}
	// Test lab evaluation: mirror local events as an NDJSON file for the
	// evaluator. Never in release builds (the file is outside retention).
	if dir := os.Getenv("SCHILD_EVENTS_NDJSON_DIR"); dir != "" {
		if keys.Release {
			a.log.Warn("SCHILD_EVENTS_NDJSON_DIR is ignored in release builds")
		} else if m, err := eventlog.OpenNDJSONMirror(dir, 256<<20, a.log); err != nil {
			a.log.Error("event NDJSON mirror not opened", "dir", dir, "err", err)
		} else {
			a.Events.Mirror = m
			a.mirror = m
			a.log.Warn("TEST LAB: local events are mirrored as NDJSON (full IPs, outside retention)", "dir", dir)
		}
	}
	return nil
}

// buildEngines wires the request path: client address resolver, geo
// database, memory and body limits, the gate, its evaluation limits and the
// per-request engines access, human check, behaviour and allowlist.
func (a *App) buildEngines(ctx context.Context, cfg *config.Site) error {
	resolver, err := a.newGateEnv(cfg)
	if err != nil {
		return err
	}
	mem := memlimit.Apply()
	a.mem = mem
	a.log.Info("go memory limit", "limit_mib", mem.Limit>>20, "source", mem.Source, "total_mib", mem.Total>>20,
		"rule", mem.Rule, "headroom_mib", max(mem.Total-mem.Limit, 0)>>20)
	bodyLimits, requestLimits := a.logBodyLimits(cfg, mem)
	a.Conns = a.newConnLimiter(cfg, resolver, requestLimits)
	a.Gate = gate.New(gate.Settings{Mode: cfg.Mode, Limits: waf.Limits{Body: int64(cfg.WAF.RequestBodyLimitBytes), Raw: cfg.WAF.RawBodyLimitBytes, Args: waf.DefaultLimits.Args, JSONDepth: waf.DefaultLimits.JSONDepth},
		Body: bodyLimits, Requests: requestLimits, EvalTimeout: time.Duration(cfg.WAF.EvalTimeoutMS) * time.Millisecond, Resolver: resolver})
	if err := a.applyEvalLimits(cfg, mem); err != nil {
		return err
	}
	a.Gate.Engine = a.Engine
	a.Gate.Geo = a.Geo
	a.Gate.Events = a.Events
	a.Gate.Metrics = a.Metrics
	a.Gate.Log = a.log
	a.Gate.Counters = gate.NewCounters()
	a.Gate.Summary = a.addSummary
	a.Gate.Sites = a.Sites
	if a.Access, err = accesslock.Open(ctx, a.core()); err != nil {
		return err
	}
	a.Gate.Access = a.Access.Lock
	if err := a.newHumanCheck(ctx); err != nil {
		return err
	}
	a.Gate.SetWaitingPage(cfg.WaitingPage.On()) // FEAT-03
	return a.newBehaviour(ctx)
}

// newGateEnv sets up the engine, the client address resolver and the geo
// database, and returns the resolver the gate and the connection limiter
// share.
func (a *App) newGateEnv(cfg *config.Site) (*clientip.Resolver, error) {
	a.Engine = &waf.Engine{}
	resolver, err := clientip.New(cfg.Ingress.TrustedProxies, cfg.Ingress.ClientIPHeaders)
	if err != nil {
		return nil, err
	}
	if broad := resolver.TooBroad(); len(broad) > 0 {
		// G5, FEAT-01: a too broad trusted proxy list would let anybody pick the
		// client address, so forwarding headers are ignored and every client
		// counts as its TCP peer until it is fixed.
		a.proxiesTooBroad = true
		a.log.Error("ingress.trusted_proxies is too broad: forwarding headers are ignored, every client counts as its TCP peer", "ranges", strings.Join(broad, ","))
	}
	a.Geo, a.GeoUpdater, err = geo.FromConfig(cfg.Geo, a.log)
	if err != nil {
		if _, ok := geo.Found(cfg.Geo.DBPath); !ok {
			// No file at all is the normal state of an installation from the
			// tarball: a note, in the words of `schild preflight`.
			a.log.Info(geo.MissingNote(cfg.Geo))
		} else {
			a.log.Warn("geo database not loaded: country and network of an address stay unknown, everything else works", "err", err)
		}
	}
	return resolver, nil
}

// logBodyLimits resolves the body and waiting-request limits from the
// config and the memory limit, and logs them.
func (a *App) logBodyLimits(cfg *config.Site, mem memlimit.Result) (bodylimit.Limits, bodylimit.RequestLimits) {
	bodyLimits := bodylimit.Limits{MaxPerClient: cfg.WAF.Body.MaxPerClient, MaxPerNetwork: cfg.WAF.Body.MaxPerNetwork,
		MaxInFlight: bodylimit.InFlightLimit(cfg.WAF.Body.MaxInFlight, bodyMemory(mem)), MaxInFlightBytes: cfg.WAF.Body.MaxInFlightBytes,
		MaxWaitingBytesPerClient: cfg.WAF.Body.MaxWaitingBytesPerClient, MaxWaitingBytesPerNetwork: cfg.WAF.Body.MaxWaitingBytesPerNetwork,
		MaxWaitingBytes:  bodylimit.WaitingLimit(cfg.WAF.Body.MaxWaitingBytes, bodyMemory(mem)),
		MaxLargeInFlight: bodylimit.LargeInFlightLimit(cfg.WAF.Body.MaxLargeInFlight, bodyMemory(mem))}
	a.log.Info("request body limits", "per_client", bodyLimits.MaxPerClient, "per_network", bodyLimits.MaxPerNetwork, "in_flight", bodyLimits.MaxInFlight, "large_in_flight", bodyLimits.MaxLargeInFlight,
		"in_flight_mib", bodyLimits.MaxInFlightBytes>>20, "waiting_mib", bodyLimits.MaxWaitingBytes>>20, "raw_kib", cfg.WAF.RawBodyLimitBytes>>10)
	requestLimits := bodylimit.RequestLimits{MaxPerClient: cfg.WAF.Requests.MaxWaitingPerClient, MaxPerNetwork: cfg.WAF.Requests.MaxWaitingPerNetwork,
		Max: bodylimit.RequestLimit(cfg.WAF.Requests.MaxWaiting, bodyMemory(mem))}
	a.log.Info("waiting request limits", "per_client", requestLimits.MaxPerClient, "per_network", requestLimits.MaxPerNetwork, "gateway", requestLimits.Max)
	return bodyLimits, requestLimits
}

// applyEvalLimits sets the evaluation slots of the gate from the config and
// the memory limit.
func (a *App) applyEvalLimits(cfg *config.Site, mem memlimit.Result) error {
	evalLimits, err := evalLimits(cfg, os.Getenv, keys.Release)
	if err != nil {
		return err
	}
	if keys.Release && (os.Getenv("SCHILD_WAF_MAX_EVALS") != "" || os.Getenv("SCHILD_WAF_QUEUE_WAIT_MS") != "") {
		a.log.Warn("SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS are test lab switches and are ignored in release builds; set waf.max_concurrent_evals and waf.queue_wait_ms in schild.yaml")
	}
	evalLimits.MemBudget = memlimit.EvalBudget(mem, gate.DefaultMemBudget)
	a.Gate.SetEvalLimits(evalLimits)
	lim := a.Gate.EvalLimits()
	a.log.Info("waf evaluation slots", "max_concurrent", lim.MaxConcurrent, "max_heavy", lim.MaxHeavy, "per_client", lim.PerClient, "net_share", config.NetEvalShare(lim.MaxHeavy),
		"queue_wait", lim.QueueWait, "mem_budget_mib", lim.MemBudget>>20)
	return nil
}

// newBehaviour builds the behaviour engine (FEAT-05, local only), the
// website block list and the allowlist, and attaches them to the gate.
func (a *App) newBehaviour(ctx context.Context) error {
	a.Behaviour = behaviour.New(a.behaviourConfig(a.Config()))
	a.Behaviour.KnownHost = a.knownSiteHost
	a.Behaviour.Sink = behaviour.Sink{
		Emit: func(id, typ string, t time.Time, data any, idx eventlog.Index) {
			a.Events.EmitWithID(id, typ, t, data, idx)
		},
		Incident: a.Gate.QueueIncident,
	}
	a.Gate.Behaviour = a.Behaviour
	a.SiteBlocks = behaviour.NewWebsiteBlockList()
	a.Gate.SiteBlocks = a.SiteBlocks
	a.reloadWebsiteBlocks(ctx)
	a.startBlockWriter(ctx)
	a.Allow = allowlist.New()
	a.Gate.Allow = a.Allow
	return nil
}

// openRules builds the WAF composer and the rule repositories, loads the
// allowlist, the kept blocks and the stored exceptions, and creates the
// first-run setup code when no user exists yet.
func (a *App) openRules(ctx context.Context, cfg *config.Site) error {
	baseWAF := waf.Config{BodyLimit: int64(cfg.WAF.RequestBodyLimitBytes), ArgsLimit: waf.DefaultLimits.Args}
	var err error
	if baseWAF.Exceptions, err = a.loadRuleExceptions(context.Background()); err != nil {
		return err
	}
	now := a.opts.Now
	if now == nil {
		now = time.Now
	}
	a.Composer = ruleset.NewComposer(a.Engine, baseWAF, a.log, a.Metrics)
	start := time.Now()
	a.Repos, err = ruleset.New(ctx, ruleset.Options{Store: a.Store, Composer: a.Composer, Settings: a, Events: a.Events, Log: a.log, Metrics: a.Metrics,
		Now: now, Mode: func() string { return a.Gate.Settings().Mode }, Hits: a.ruleHits, CRSVersion: buildinfo.CRSVersion, OnLocal: a.setConfigHash, Websites: a.protectedWebsites})
	if err != nil {
		return err
	}
	a.Repos.Prepare(ctx)
	a.Gate.Rules = a.Repos
	if err := a.Repos.Start(); err != nil {
		return fmt.Errorf("build WAF: %w", err)
	}
	a.log.Info("WAF ready", "crs", cfg.Rules.CRS.State, "crs_version", buildinfo.CRSVersion, "crowdsec", cfg.Rules.Crowdsec.State,
		"local", cfg.Rules.Local.State, "local_rules", a.Repos.LocalRules(), "build", time.Since(start).Round(time.Millisecond))
	a.Metrics.BaselineProtection.Set(boolf(cfg.Rules.CRS.State != rules.StateOff))
	if err := a.ReloadAllow(ctx); err != nil {
		return err
	}
	a.restoreBlocks(ctx)
	if xs, err := a.Store.ActiveExceptions(ctx, time.Now()); err == nil {
		a.Gate.Exceptions.Load(xs)
	}
	if !a.Store.HasUsers(ctx) {
		if a.Store.PendingSetupHash(ctx) != nil {
			a.resetPending = true // code shown once by schild dashboard reset-password
		} else {
			a.setupCode = dashboard.NewSetupCode()
		}
	}
	return nil
}

// wireManagement builds the dashboard server, the host agents, the
// monitoring, crawler and behaviour state, and the agent and integration
// APIs the dashboard reports from.
func (a *App) wireManagement(ctx context.Context, cfg *config.Site) error {
	a.newDashboard(cfg)
	if err := a.wireDashboardHosts(ctx, cfg); err != nil {
		return err
	}
	a.Monitor = a.newMonitor(cfg)
	a.Gate.Monitor = a.Monitor
	a.Dashboard.Monitor = a.Monitor
	// FEAT-07: after the monitor, so the policies use its bot engine.
	if err := a.newCrawlers(ctx); err != nil {
		return err
	}
	a.wireDashboardSources()
	a.AgentAPI = a.newAgentAPI()
	a.newModules()
	// FEAT-10: what `schild firewall run` said in its last call.
	a.Dashboard.FirewallState = a.AgentAPI.Firewall.State
	a.loadAgentSwitch(ctx)
	a.OnSharedKey(agentAPIStoreKey, a.followAgentSwitch)
	a.Dashboard.AgentAPI = a.agentAPIState
	a.Dashboard.SetAgentAPI = a.setAgentAPI
	return nil
}

// newDashboard builds the dashboard server with its routes, geo lookup and
// event log, and the cluster callbacks when the cluster is enabled.
func (a *App) newDashboard(cfg *config.Site) {
	a.Dashboard = &dashboard.Server{St: a.Store, Gate: a.Gate, Allow: dashboardAllowAPI{l: a.Allow},
		AllowValidate: dashboardAllowValidate, AllowExpiry: dashboardAllowExpiry,
		Routes: dashboard.RouteFuncs{
			List: a.ListRoutes,
			Get:  a.GetRoute,
			Put: func(ctx context.Context, r routes.Route) error {
				return a.PutRoute(ctx, r)
			},
			Delete: func(ctx context.Context, id string) error {
				return a.DeleteRoute(ctx, id)
			},
		},
		Geo: a.Geo, Events: a.Events, Config: a.Config, Apply: a.Apply, ReloadAllow: a.ReloadAllow, SetupCode: a.setupCode,
		Version: buildinfo.String(), CRSVersion: buildinfo.CRSVersion, Started: a.started, Log: a.log, UI: webui.Handler(),
		ScriptHashes: webui.InlineScriptHashes(), ProxiesTooBroad: a.proxiesTooBroad, ProxyMissing: a.Gate.Proxies.Missing,
		Listen: cfg.Listen.Dashboard, SettingsDropped: a.SettingsDropped, Audit: a.Audit}
	if cfg.Cluster.Enabled {
		// Without cluster.enabled the dashboard answers "single" by itself.
		a.Dashboard.Group = a.GroupStatus
		a.Dashboard.MemberName = func() string {
			if node := a.Cluster; node != nil {
				return node.Name()
			}
			return ""
		}
		a.Dashboard.ClusterReasons = a.clusterReasons
		a.Dashboard.BlockNode = a.blockNode
	}
	if a.resetPending {
		a.Dashboard.LoadPendingSetup(context.Background())
	}
}

// wireDashboardHosts attaches the host agents, the rule repositories, the
// access lock and the behaviour engine to the dashboard, and logs the
// configuration applied at start.
func (a *App) wireDashboardHosts(ctx context.Context, cfg *config.Site) error {
	a.Hosts = a.newHosts(ctx, cfg)
	a.Dashboard.Hosts = a.Hosts
	a.Dashboard.Repos = a.Repos
	a.Dashboard.Access = a.dashboardAccess()
	a.Dashboard.HumanCheck = a.dashboardHumanCheck()
	a.Dashboard.Behaviour = dashboardBehaviour{e: a.Behaviour}
	a.Dashboard.BehaviourDefaults = dashboardBehaviourDefaults()
	a.Dashboard.CompileLimit = dashboardCompileLimit
	a.Dashboard.OwnAddress = a.ownAddress
	a.Dashboard.GeoOf = a.geoOf
	a.Dashboard.ApplyBehaviour = a.ApplyBehaviour
	a.Dashboard.SetDashboardLimits = a.SetDashboardLimits
	a.Dashboard.DashboardLimits = a.DashboardLimits
	a.Dashboard.InstalledAt = a.InstalledAt
	a.Dashboard.ApplyDistributed = a.ApplyDistributed
	a.logConfigChange(ctx, a.started, "", cfg)
	a.auditConfigApplied(ctx, cfg)
	a.setConfigHash(a.Repos.LocalText())
	return nil
}

// wireDashboardSources attaches the crawlers, the rule exceptions, the
// request ring, the bot catalogue and the sites to the dashboard.
func (a *App) wireDashboardSources() {
	a.Dashboard.Crawlers = a.dashboardCrawlers()
	a.Dashboard.Exceptions = a.listRuleExceptions
	a.Dashboard.CreateException = func(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
		x, err := a.createRuleException(ctx, req, "", "")
		return x, dashboardRefusal(err)
	}
	a.Dashboard.RemoveException = func(ctx context.Context, key string, rules []string) (bool, error) {
		ok, err := a.removeRuleException(ctx, key, rules, "", "", "")
		return ok, dashboardRefusal(err)
	}
	a.Dashboard.Requests = a.Requests
	if a.Exporter != nil && a.Requests != nil {
		a.Requests.OnLocal = a.Exporter.EmitRequest
	}
	if a.botEngine != nil {
		a.Dashboard.Bots = a.botDir
	}
	a.Dashboard.Sites = a.Sites
}

// geoOf looks up an address for the dashboard; without a geo database
// every address is unknown.
func (a *App) geoOf(ip netip.Addr) events.Geo {
	if a.Geo == nil {
		return events.Geo{Country: "ZZ", NetClass: "unknown"}
	}
	g := a.Geo.Lookup(ip)
	return events.Geo{Country: g.Country, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
}

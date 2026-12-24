package core

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/core/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/core/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
	"github.com/deutschland-schild/schild/gateway/internal/lib/body_temp"
)

// Options of a run.
type Options struct {
	ConfigPath string
	DataDir    string // overrides storage.path (SCHILD_DATA_DIR)
	Log        *slog.Logger
	// Test hooks.
	NoListeners bool // do not start Caddy, dashboard and metrics listeners
	// BodyTemp is set by the process that owns the data directory: it
	// empties the temp space of bodies and points this process at it. Tests
	// leave it off, TMPDIR belongs to the whole test binary.
	BodyTemp bool
	Now      func() time.Time // clock of the rule repositories (tests)
	// BotsNow is the clock of the bot engine: the age of the range
	// snapshots (tests; nil: time.Now).
	BotsNow func() time.Time
	// BeforeLoops runs before Start starts the loops (tests).
	BeforeLoops func(gw *Gateway)
	// ConfigBytes is schild.yaml content already read from disk (Caddy
	// plugin). When set, LoadConfig uses it instead of reading
	// ConfigPath again, so the instance runs exactly the bytes that were
	// checked (no second read, no time-of-check / time-of-use gap).
	ConfigBytes []byte
	// Caddyfile is the Caddyfile of the config Caddy starts, nil without one
	// (caddyfile.go).
	//
	// TODO(RFC-0153): the gateway needs the websites, not the Caddyfile. The
	// adapter shall hand them over (section 3, "TODO").
	Caddyfile *caddy_config.Caddyfile
	// Modules are those of the first config.
	Modules LoadedModules
	// Load gives Caddy a config, nil in tests without Caddy.
	Load func(cfgJSON []byte) error
}

// TestOptions changes the options of a gateway that Caddy starts. nil outside
// of tests; package apptest sets it.
var TestOptions func(*Options)

// Gateway is one running schild.
type Gateway struct {
	// run is the state of Start and Stop (run.go).
	run runState
	// ingress is the Caddyfile that runs (ReloadIngress).
	ingress caddy_config.RunningConfig
	first   *caddy_config.CheckedCaddyfile // the Caddyfile of Options.Caddyfile
	mem     memlimit.Result
	opts    Options
	log     *slog.Logger
	mu      sync.Mutex
	cfg     atomic.Pointer[config.Site]
	base    map[string]any
	dataDir string

	Store *store.Store
	// Audit is the audit log (FEAT-16): every change with who made it.
	Audit       *auditlog.Log
	auditStream io.Writer
	// Retention deletes old data. retentionRuntime is what people changed of its
	// settings, under mu.
	Retention        *retention.Retention
	retentionRuntime *retention.RuntimeConfigStore
	// Rule exceptions of agents (ADR-0006), exceptionsMu around changes.
	// grants is what the store holds, exceptions the same read as
	// exceptions with the SecRule ids of this gateway (exceptionNums).
	exceptionsMu  sync.Mutex
	grants        []contractapi.ExceptionGrant
	exceptions    []contractapi.RuleException
	exceptionNums exceptionNumbers
	Gate          *gate.Gate
	Events        *eventlog.Log
	Metrics       *metrics.Metrics
	// Released are the clients the operator released for a time.
	Released *released_clients.ReleasedClients
	// counters are what the gate counted since the start.
	counters *stats.Counters

	// setupCode is there before the dashboard has a password, also in a build
	// without it: `schild dashboard` works on it.
	setupCode  *dashboard_access.SetupCodeState
	mirror     *eventlog.NDJSONMirror
	sumFlushMu sync.Mutex
	sumRetry   map[store.SummaryKey]int
	sumMu      sync.Mutex
	summaries  map[store.SummaryKey]int
	started    time.Time
	// Monitor is traffic and server monitoring (FEAT-11); nil when off.
	Monitor monitoring.Numbers
	// Requests is the request ring (FEAT-11); nil when off.
	Requests monitoring.Requests
	// modules are those of the config that runs (modules.go).
	modules atomic.Pointer[moduleSet]
	// handover is held for reading while modules get events, and for writing while
	// a reload replaces them: so an instance gets nothing after its Stop, and
	// nothing is lost in between.
	handover sync.RWMutex
	// Sites are the websites of this gateway (v0.5, FEAT-04).
	Sites *sites.Registry
	// budget is the last disk budget check (ADR-0011).
	budget atomic.Pointer[diskbudget.Figures]
	// proxiesTooBroad: forwarding headers are ignored (G5, FEAT-01).
	proxiesTooBroad bool
	// Conns bounds the open connections of the ingress (ADR-0003).
	Conns *connlimit.Limiter
	// configHash is the config version of the agent API (ADR-0003).
	configHash atomic.Pointer[string]
	// loops are the background loops of the gateway itself. Stop waits for them before it
	// closes the stores. The modules have their own, and end them in their Stop.
	loops background_loops.BackgroundLoops
	// loopsCtx is the context of Loops, which ends them.
	loopsCtx context.Context
	// membership is set for a gateway of a group, from the first config on
	// (checkSameGroup). groupName and groupNodeID are its name and its node id there;
	// "": it is in none yet.
	membership             *cluster.Membership
	groupName, groupNodeID string
	// groupHashKey keys the hashes the nodes compare: of their state and, in the
	// modules, of what they count. nil: the node has none.
	groupHashKey *[16]byte
	// ruleRetry is when the rules are built again that did not build with what the
	// group sent (reloadSharedRules). Only the sync of the group touches it.
	ruleRetry time.Time
	// rulesOn: people switched a rule repository on, in a build without the module that
	// has them (modules_waf.go).
	rulesOn atomic.Bool
	// drainCh is closed by Drain.
	drainCh   chan struct{}
	drainOnce sync.Once
	// components holds subsystems managed through Gateway's explicit lifecycle
	// (lifecycle.go: startComponents, applyComponents, cleanupComponents).
	components []Component
}

const (
	// overlayKey held all settings of the dashboard before the retention and the modules
	// had keys of their own. They take over what it holds at their first start.
	overlayKey     = "settings_overlay_v1"
	installedAtKey = "installed_at_v1"
)

// Config returns the effective configuration.
func (gw *Gateway) Config() *config.Site { return gw.cfg.Load() }

// SetupCode returns the first-run code ("" once a password is set).
func (gw *Gateway) SetupCode() string { return gw.setupCode.FirstRunCode() }

// NewGateway builds the gateway without starting listeners or loops. The phase helpers
// in init.go run in order: store and configuration, shared services, the
// protection engines, the rule repositories, the management servers, then the
// mesh listener.
func NewGateway(ctx context.Context, opts Options) (_ *Gateway, err error) {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	cfg, base, err := config_file.Parse(opts.ConfigPath, opts.ConfigBytes)
	if err != nil {
		return nil, err
	}
	gw := &Gateway{opts: opts, membership: membershipOf(opts.Modules.Factories), log: log, loops: background_loops.BackgroundLoops{Log: log}, base: base, summaries: map[store.SummaryKey]int{}, started: time.Now().UTC(), Released: released_clients.NewReleasedClients(), counters: stats.NewCounters(), drainCh: make(chan struct{}), run: runState{done: make(chan struct{})}}
	gw.dataDir = config_file.DataDir(cfg, opts.DataDir)
	ctx, gw.run.cancelNew = context.WithCancel(ctx)
	defer func() {
		if err != nil {
			gw.run.cancelNew()
		}
	}()
	if opts.BodyTemp {
		// openStore points TMPDIR at the temp space of bodies: claim it
		// while it still holds the previous value.
		gw.run.tmpClaim = pushTmpdirClaim(body_temp.Dir(gw.dataDir))
		defer func() {
			if err != nil {
				releaseTmpdirClaim(gw.run.tmpClaim)
			}
		}()
	}
	if cfg, err = gw.openStore(ctx, cfg); err != nil {
		return nil, err
	}
	gw.cfg.Store(cfg)
	if opts.Caddyfile != nil {
		if err := caddy_config.DropSentCaddyfile(cfg, gw.dataDir, gw.log); err != nil {
			return nil, err
		}
		if gw.first, err = gw.configFor(cfg, opts.Modules.Factories).CheckCaddyfileOf(opts.Caddyfile); err != nil {
			return nil, err
		}
	}
	if err := gw.prepareServices(ctx, cfg); err != nil {
		return nil, err
	}
	if err := gw.buildEngines(ctx, cfg); err != nil {
		return nil, err
	}
	if err := gw.openStored(ctx); err != nil {
		return nil, err
	}
	if err := gw.wireManagement(ctx, cfg); err != nil {
		return nil, err
	}
	gw.registerDefaultComponents()
	gw.Gate.SetReady(true)
	return gw, nil
}

func boolf(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// ruleHits are the rule hits of the last 24 h and the requests of that
// window, for the rule lists.
func (gw *Gateway) ruleHits(now time.Time) (map[string]int64, int64) {
	return gw.counters.Hits.Rules(now), gw.counters.Rolling.Sum(stats.Requests, 24*time.Hour, now)
}

func (gw *Gateway) addSummary(outcome, country string, t time.Time) {
	k := store.SummaryKey{Hour: t.Unix() / 3600, Outcome: outcome, Country: country}
	gw.sumMu.Lock()
	gw.summaries[k]++
	gw.sumMu.Unlock()
}

func (gw *Gateway) flushSummaries(ctx context.Context) {
	// The timer and shutdown may overlap. Only hold sumMu for the swap,
	// never while waiting for SQLite on the request path.
	gw.sumFlushMu.Lock()
	defer gw.sumFlushMu.Unlock()
	gw.sumMu.Lock()
	fresh := gw.summaries
	gw.summaries = map[store.SummaryKey]int{}
	gw.sumMu.Unlock()
	// Keep at most one failed interval. Retry it separately so a persistent
	// outage cannot accumulate an unbounded history or lose fresh counts.
	if len(gw.sumRetry) > 0 {
		if _, err := gw.Store.AddSummaries(ctx, gw.sumRetry); err != nil {
			gw.log.Error("summary retry failed, dropping previous interval", "err", err)
			gw.summariesDropped(gw.sumRetry)
		}
		gw.sumRetry = nil
	}
	if retry, err := gw.Store.AddSummaries(ctx, fresh); err != nil {
		if retry {
			gw.sumRetry = fresh
		} else {
			// The commit was tried and its outcome is not known. Writing
			// the interval again could count it twice, so it is given up.
			gw.summariesDropped(fresh)
		}
		gw.log.Error("write summaries", "err", err, "retry_pending", retry)
	}
}

// summariesDropped counts the requests of an interval that is given up.
func (gw *Gateway) summariesDropped(s map[store.SummaryKey]int) {
	if gw.Metrics == nil {
		return
	}
	n := 0
	for _, c := range s {
		n += c
	}
	gw.Metrics.SummaryCountsDropped.Add(float64(n))
}

// Loops starts the background goroutines (no listeners): those of the gateway itself, and
// the modules in the order of their StartSlot.
func (gw *Gateway) Loops(ctx context.Context) {
	gw.loopsCtx = ctx
	gw.letGroupDecideOnTraffic()
	set := gw.modules.Load()
	for slot := range modules.StartSlots() {
		if slot == modules.StartSlotEvents {
			gw.startComponents(ctx)
		}
		set.startSlot(slot)
	}
}

func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}

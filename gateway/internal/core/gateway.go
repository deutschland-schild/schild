package core

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/core/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/limits/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/core/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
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
	Caddyfile *Caddyfile
	// Modules are those of the first config.
	Modules LoadedModules
	// Listen opens the listeners of the modules, nil for none (tests).
	Listen func(addr string) (net.Listener, error)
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
	ingress runningIngress
	first   *nextIngress // the Caddyfile of Options.Caddyfile
	mem     memlimit.Result
	opts    Options
	log     *slog.Logger
	mu      sync.Mutex
	cfg     atomic.Pointer[config.Site]
	base    map[string]any
	overlay map[string]any
	dataDir string

	Store *store.Store
	// Audit is the audit log (FEAT-16): every change with who made it.
	Audit       *auditlog.Log
	auditStream io.Writer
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

	// setupCode is there before the dashboard has a password, also in a build
	// without it: `schild dashboard` works on it.
	setupCode *dashboard_access.SetupCodeState
	// droppedOverlay and droppedLimits: what the dashboard stored did not fit
	// schild.yaml at start and is not applied (stored.go).
	droppedOverlay atomic.Bool
	droppedLimits  atomic.Bool
	mirror         *eventlog.NDJSONMirror
	sumFlushMu     sync.Mutex
	sumRetry       map[store.SummaryKey]int
	sumMu          sync.Mutex
	summaries      map[store.SummaryKey]int
	started        time.Time
	// dashLimits are the rate limits created in the dashboard (FEAT-05); they
	// are appended to behaviour.rate_limits and validated with the file.
	dashLimits []config.RateLimit
	// Monitor is traffic and server monitoring (FEAT-11); nil when off.
	Monitor modules.Numbers
	// Requests is the request ring (FEAT-11); nil when off.
	Requests modules.Requests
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
	// capUnreachable: the last size-cap pass could not reach the cap
	// (hint store_cap_unreachable, ADR-0011); capWarnedAt rate-limits its log
	// line to one per hour.
	capUnreachable atomic.Bool
	capWarnedAt    time.Time
	// proxiesTooBroad: forwarding headers are ignored (G5, FEAT-01).
	proxiesTooBroad bool
	// Conns bounds the open connections of the ingress (ADR-0003).
	Conns *connlimit.Limiter
	// configHash is the config version of the agent API (ADR-0003).
	configHash atomic.Pointer[string]
	// loops are the background loops of goLoop; Run waits for them before it
	// closes the stores.
	loops sync.WaitGroup
	// loopsCtx is the context of Loops, which the loops of the modules end with.
	loopsCtx context.Context
	// groupNodeID is the node id of this gateway in its group; "": none.
	groupNodeID string
	// groupHashKey keys the hashes the nodes compare: of their state and, in the
	// modules, of what they count. nil: the node has none.
	groupHashKey *[16]byte
	// ruleRetry is when the rules are built again that did not build with what the
	// group sent (reloadSharedRules). Only the sync of the group touches it.
	ruleRetry time.Time
	// drainCh is closed by Drain.
	drainCh   chan struct{}
	drainOnce sync.Once
	// components holds subsystems managed through Gateway's explicit lifecycle
	// (lifecycle.go: startComponents, applyComponents, cleanupComponents).
	components []Component
}

const (
	overlayKey     = "settings_overlay_v1"
	dashLimitsKey  = "behaviour_rate_limits_v1"
	installedAtKey = "installed_at_v1"
)

// Config returns the effective configuration.
func (gw *Gateway) Config() *config.Site { return gw.cfg.Load() }

// SetupCode returns the first-run code ("" once a password is set).
func (gw *Gateway) SetupCode() string { return gw.setupCode.FirstRunCode() }

// DataDir resolves the data directory to an absolute path.
func DataDir(cfg *config.Site, override string) string {
	dir := cfg.Storage.Path
	if v := os.Getenv("SCHILD_DATA_DIR"); v != "" {
		dir = v
	}
	if override != "" {
		dir = override
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir // the working directory is gone
}

// NewGateway builds the gateway without starting listeners or loops. The phase helpers
// in init.go run in order: store and configuration, shared services, the
// protection engines, the rule repositories, the management servers, then the
// mesh listener.
func NewGateway(ctx context.Context, opts Options) (_ *Gateway, err error) {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	cfg, base, err := loadConfig(opts.ConfigPath, opts.ConfigBytes)
	if err != nil {
		return nil, err
	}
	if err := CheckHostAgents(cfg, os.Getenv); err != nil {
		return nil, err
	}
	gw := &Gateway{opts: opts, log: log, base: base, overlay: map[string]any{}, summaries: map[store.SummaryKey]int{}, started: time.Now().UTC(), drainCh: make(chan struct{}), run: runState{done: make(chan struct{})}}
	gw.dataDir = DataDir(cfg, opts.DataDir)
	ctx, gw.run.cancelNew = context.WithCancel(ctx)
	defer func() {
		if err != nil {
			gw.run.cancelNew()
		}
	}()
	if opts.BodyTemp {
		// openStore points TMPDIR at the temp space of bodies: claim it
		// while it still holds the previous value.
		gw.run.tmpClaim = pushTmpdirClaim(BodyTempDir(gw.dataDir))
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
		if err := dropSentCaddyfile(cfg, gw.dataDir, gw.log); err != nil {
			return nil, err
		}
		if gw.first, err = gw.readLoaded(cfg, nil, opts.Caddyfile); err != nil {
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
	if gw.Gate == nil || gw.Gate.Counters == nil {
		return map[string]int64{}, 0
	}
	return gw.Gate.Counters.Hits.Rules(now), gw.Gate.Counters.Rolling.Sum(stats.Requests, 24*time.Hour, now)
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

// Retention applies the retention settings once: age retention, the
// bounded tables and one size-cap pass (ADR-0011).
func (gw *Gateway) Retention(ctx context.Context) {
	c := gw.Config().Retention
	res, err := gw.Store.ApplyRetention(ctx, time.Now().UTC(), store.Retention{RawIPDays: c.RawIPDays, EventsDays: c.EventsDays, MaxSizeMB: c.MaxSizeMB, SummariesDays: c.SummariesDays,
		Expired: gw.allowExpired}, store.TruncateBody)
	if err != nil {
		gw.log.Error("retention", "err", err)
		return
	}
	calls := 0
	if res.Cap != nil {
		calls = res.Cap.Calls
		gw.noteCap(res.Cap, time.Now())
	}
	gw.retainAudit(ctx)
	gw.auditTokensExpired(ctx)
	if res.Truncated+res.Deleted+res.DeletedSize+calls+res.KeptBlocks+res.Allow > 0 {
		gw.log.Info("retention applied", "ip_truncated", res.Truncated, "deleted_age", res.Deleted, "deleted_size", res.DeletedSize, "agent_calls_trimmed", calls,
			"kept_blocks_ended", res.KeptBlocks, "allowlist_expired", res.Allow)
	}
}

// noteCap keeps the outcome of a size-cap pass for the hint
// store_cap_unreachable and logs at most one warning per hour while the cap
// cannot be reached.
func (gw *Gateway) noteCap(r *store.CapResult, now time.Time) {
	gw.capUnreachable.Store(r.Unreachable)
	if r.Unreachable && now.Sub(gw.capWarnedAt) >= time.Hour {
		gw.capWarnedAt = now
		gw.log.Warn("schild.db stays above retention.max_size_mb: every value class is at its floor of newest rows (store_cap_unreachable)",
			"used_bytes", r.UsedAfter, "cap_bytes", r.CapBytes)
	}
}

// retentionLoop runs Retention (age retention, bounded tables, size cap)
// at start and every 10 minutes, and a size-cap pass alone as soon as the
// writers wrote a tenth of the cap (storage.CheckDue, ADR-0011).
func (gw *Gateway) retentionLoop(ctx context.Context) {
	sched := store.NewCapScheduler(gw.Store)
	check := func() {
		now := time.Now()
		maxMB := gw.Config().Retention.MaxSizeMB
		if !sched.Due(now, maxMB) {
			return
		}
		full := sched.Full(now)
		sched.Ran(now)
		if full {
			gw.Retention(ctx)
			return
		}
		res, err := gw.Store.SizeCap(ctx, maxMB)
		if err != nil {
			gw.log.Error("size cap", "err", err)
			return
		}
		gw.noteCap(res, time.Now())
		if n := res.Total(); n > 0 {
			gw.log.Info("size cap applied", "deleted_size", n-res.Calls, "agent_calls_trimmed", res.Calls, "used_bytes", res.UsedAfter, "cap_bytes", res.CapBytes)
		}
	}
	check()
	every(ctx, time.Second, check)
}

// Loops starts the background goroutines (no listeners).
func (gw *Gateway) Loops(ctx context.Context) {
	gw.loopsCtx = ctx
	gw.startComponents(ctx)
	gw.startGroup()
	gw.startJobs(ctx)
	gw.modules.Load().start()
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

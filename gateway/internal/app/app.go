// Package app wires `schild run`: configuration, the local store, the WAF
// engine, the gate inside the embedded Caddy, the rule repositories, the
// dashboard and the metrics endpoint, plus the background loops (event
// writer, retention, crowdsec updates, allowlist reloads).
//
// The dashboard runs in-process on its own listener (default
// 127.0.0.1:8788). This is the documented prototype fallback for "dashboard as a
// separate least-privilege process": both share the same binary and user;
// the dashboard listener is bound to localhost by default and every API
// call needs a login.
package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/bots"
	"github.com/deutschland-schild/schild/gateway/internal/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/exporter"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/gate"
	"github.com/deutschland-schild/schild/gateway/internal/host/hosts"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/geo"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/waf"
	"github.com/deutschland-schild/schild/gateway/internal/management/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/management/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/management/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/platform/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/platform/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/platform/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/platform/stats"
	"github.com/deutschland-schild/schild/gateway/internal/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/sites"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// Options of a run.
type Options struct {
	ConfigPath string
	DataDir    string // overrides storage.path (SCHILD_DATA_DIR)
	Log        *slog.Logger
	// Test hooks.
	NoListeners bool // do not start Caddy, dashboard and metrics listeners
	// BodyTemp is set by `schild run`, which owns the data directory: it
	// empties the temp space of bodies and points this process at it. Tests
	// leave it off, TMPDIR belongs to the whole test binary.
	BodyTemp bool
	Now      func() time.Time // clock of the rule repositories (tests)
	// BotsNow is the clock of the bot engine: the age of the range
	// snapshots (tests; nil: time.Now).
	BotsNow func() time.Time
	// configBytes is schild.yaml content already read from disk (Session,
	// Caddy plugin). When set, LoadConfig uses it instead of reading
	// ConfigPath again, so the instance runs exactly the bytes whose digest
	// identified it (no second read, no time-of-check / time-of-use gap).
	configBytes []byte
}

// App is one running schild.
type App struct {
	// ingress is the Caddyfile that runs (ReloadIngress).
	ingress runningIngress
	routes  routeManager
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
	Engine        *waf.Engine
	// Composer builds and swaps the WAF, Repos are the rule repositories
	// crs, crowdsec and local (ADR-0004).
	Composer  *ruleset.Composer
	Repos     *ruleset.Registry
	Gate      *gate.Gate
	Allow     *allowlist.List
	Geo       *geo.DB
	Events    *eventlog.Log
	Exporter  *exporter.Dispatcher
	Metrics   *metrics.Metrics
	Dashboard *dashboard.Server
	// Hosts is the server check and agents (FEAT-16); nil without host_check.
	Hosts *hosts.Gateway

	// GeoUpdater downloads the geo database with the operator's own key
	// (geo.provider ipinfo or maxmind, FEAT-11); nil with dbip.
	GeoUpdater *geo.Updater

	setupCode    string
	resetPending bool
	// droppedOverlay and droppedLimits: what the dashboard stored did not fit
	// schild.yaml at start and is not applied (stored.go).
	droppedOverlay atomic.Bool
	droppedLimits  atomic.Bool
	mirror         *eventlog.NDJSONMirror
	sumFlushMu     sync.Mutex
	sumRetry       map[store.SummaryKey]int
	sumMu          sync.Mutex
	summaries      map[store.SummaryKey]int
	allowVersion   atomic.Int64
	allowReloadMu  sync.Mutex // one ReloadAllow at a time
	started        time.Time
	// dashLimits are the rate limits created in the dashboard (FEAT-05); they
	// are appended to behaviour.rate_limits and validated with the file.
	dashLimits []config.RateLimit
	// Behaviour is FEAT-05 (shared with the gate).
	Behaviour *behaviour.Engine
	// SiteBlocks holds website-scoped manual blocks (FEAT-04 §7, ADR-0009).
	SiteBlocks  *behaviour.WebsiteBlockList
	siteAllowMu sync.Mutex
	siteBlockMu sync.Mutex
	// Monitor is traffic and server monitoring (FEAT-11); nil when off.
	Monitor *monitoring.Monitor
	// Requests is the request ring (FEAT-11); nil when off.
	Requests *reqring.Ring
	// botEngine, robots and botDir: bot catalogue, verification (FEAT-07, FEAT-11) and
	// robots.txt observation (nil with monitoring off).
	botEngine *bots.Engine
	robots    *bots.Robots
	botDir    botDir
	// AgentAPI is the agent API (FEAT-11). It is always built; whether its
	// listener is open is the switch (FEAT-13, ADR-0007, agentSwitch).
	AgentAPI *agentapi.Server
	// IntegrationAPI is the API for portal backends (ADR-0009); its listener
	// starts only with integration_api.enabled.
	IntegrationAPI *integrationapi.Server
	integration    integrationListener
	agent          agentSwitch
	// blockOps feeds the writer of kept behaviour blocks (FEAT-05 amendment);
	// blockWriterDone is closed when the writer returned (the app's context
	// ended), so a flush after that returns instead of waiting for goroutine
	// that is gone.
	blockOps        chan blockOp
	blockWriterDone chan struct{}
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
	// Access is the access lock (FEAT-09 step 1); accessMu around changes.
	Access   *accesslock.Lock
	accessMu sync.Mutex
	// HumanCheck is browser verification and Under Attack (ADR-0017 v1_cut).
	HumanCheck   *humancheck.Gate
	humanCheckMu sync.Mutex
	// Crawlers is crawler control (FEAT-07); crawlersMu around changes.
	Crawlers   *crawlers.Control
	crawlersMu sync.Mutex
	// Cluster is this gateway as a node of its group (ADR-0010); nil
	// without cluster.enabled or before the node joined a group.
	Cluster     *cluster.Node
	groupBlocks groupBlocks
	// loopsStarted is set when Loops has returned (LoopsStarted).
	loopsStarted atomic.Bool
	// readyNoted is the readiness the log last named (noteReadiness).
	readyNoted, readyNotedOnce atomic.Bool
	// groupData shares events, incidents and requests (cluster_data.go);
	// erased: when each address was erased in the group.
	groupData *groupData
	// groupMetrics: the metric buckets of the other gateways (cluster_metrics.go).
	groupMetrics *groupMetrics
	erased       erasedSet
	// groupVersions: the config and build versions the other gateways of
	// the group told; groupConfig is this node's (cluster_status.go).
	groupVersions groupVersions
	// firstKeysSince, firstKeysLead: since when this node keeps back a thing
	// made once for the group, and since when it keeps the group's tasks
	// (holdFirstKeys; under sharedMu).
	firstKeysSince, firstKeysLead time.Time
	firstKeysDone                 bool
	// sharedApplied: what the node took of its group was applied once since
	// it came in step; inStepNoted: the mark for it is written (inService).
	sharedApplied, inStepNoted atomic.Bool
	// The loop of the shared things works only when there is something to
	// do (cluster_state.go syncShared). storeWatch: whether schild.db
	// changed; sharedDue: a round is asked for; sharedRan, sharedWasSynced:
	// the last round (under sharedMu); sharedRounds counts the rounds that
	// worked (tests). stateGen moves with everything that may change the
	// state this node hashes (cluster_fingerprint.go).
	storeWatch      *store.Watcher
	sharedDue       atomic.Bool
	sharedRan       time.Time
	sharedRuleRetry time.Time // next attempt after failed activation, under sharedMu
	sharedWasSynced bool
	sharedRounds    atomic.Int64
	stateGen        atomic.Uint64
	// Keys of the store shared without registration (cluster_generic.go);
	// guarded by sharedMu, the hooks by their own lock.
	// sharedRepair: classes whose things are compared with the group's
	// records in the next round (cluster_fingerprint.go).
	sharedRepair map[string]bool
	stateWatch   stateWatch
	// groupHashKey keys the hashes of the state the nodes compare.
	groupHashKey               [16]byte
	sharedNamed, sharedGeneric map[string]bool
	sharedGenericCaught        bool
	sharedHooksMu              sync.Mutex
	sharedHooks                map[string]func(context.Context, []byte)
	// warmDone: the running counts of the group were taken at the start, or
	// there was nobody to take them from; warmFailed: a member was in reach
	// and they were not taken (cluster_warm.go). clockOut: the node left
	// traffic because its clock is off the group's (cluster_clock.go).
	warmDone, warmFailed, clockOut atomic.Bool
	// firstSyncWaitNS overrides the process-wide firstSyncWait for this node
	// alone (tests: parallel warm-start tests on slow CI runners).
	firstSyncWaitNS atomic.Int64
	// testClocks stands in for the clocks of the members in reach (tests).
	testClocks  atomic.Pointer[func() []time.Duration]
	groupConfig atomic.Pointer[string]
	// shared are the whole values the group shares (cluster_state.go);
	// sharedMu around taking and publishing them.
	shared   []sharedThing
	sharedMu sync.Mutex
	// sharedPending: entries other nodes changed, per thing, waiting for
	// the loop; sharedMarks: what this node last brought in step, per thing
	// and entry; sharedCaught: things whose group entries were taken once.
	sharedPending map[string]map[string]pendingEntry
	// sharedBeforeWrite, when set, runs before the sync writes a thing it
	// put together (tests: a change made on this node at that moment).
	sharedBeforeWrite func(thing string)
	// sharedGet, when set, stands in for the lookup of the record of an
	// entry (entryRecord); tests make a lookup fail with it.
	sharedGet func(thing, entry string) (*contract.Record, error)
	// sharedState, when set, stands in for the read of the records of the
	// class of a thing ("class/id") at its first round in step
	// (classState); tests make it fail.
	sharedState func(thing string) ([]*contract.Record, error)
	sharedMarks map[string]map[string]string
	// sharedBase: per thing and entry the hash of the bytes this node held
	// when it brought the entry in step, the mark 0.1.0-alpha.15 reads
	// (marksOf).
	sharedBase   map[string]map[string]string
	sharedCaught map[string]bool
	// hubShare is the hub source as the group shares its index
	// (cluster_hub.go); tests put another one in.
	hubShare atomic.Pointer[hubIndex]
	// clusterNode: the node New opened, which startCluster runs;
	// groupHash: the engine hashes under the key of the group.
	clusterNode *cluster.Node
	groupHash   bool
	// groupNodeID is the node id of this gateway in its group; "": none.
	groupNodeID string
	// draining: the node left traffic (readiness 503) and stops; drainCh
	// is closed by Drain. started is when Run began to serve.
	draining  atomic.Bool
	drainCh   chan struct{}
	drainOnce sync.Once
	// GroupFiles shares the certificate storage with the group
	// (cluster_files.go); nil without a group or without a Caddyfile.
	GroupFiles *groupFiles
	// components holds subsystems managed through App's explicit lifecycle
	// (lifecycle.go: startComponents, applyComponents, cleanupComponents).
	components []Component
}

const (
	overlayKey     = "settings_overlay_v1"
	dashLimitsKey  = "behaviour_rate_limits_v1"
	installedAtKey = "installed_at_v1"
)

// Config returns the effective configuration.
func (a *App) Config() *config.Site { return a.cfg.Load() }

// SetupCode returns the first-run code ("" when a password exists).
func (a *App) SetupCode() string { return a.setupCode }

// DataDir resolves the data directory.
func DataDir(cfg *config.Site, override string) string {
	if override != "" {
		return override
	}
	if v := os.Getenv("SCHILD_DATA_DIR"); v != "" {
		return v
	}
	return cfg.Storage.Path
}

// New builds the app without starting listeners or loops. The phase helpers
// in init.go run in order: store and configuration, shared services, the
// protection engines, the rule repositories, the management servers, then the
// mesh listener.
func New(ctx context.Context, opts Options) (*App, error) {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	cfg, base, err := loadConfig(opts.ConfigPath, opts.configBytes)
	if err != nil {
		return nil, err
	}
	if err := CheckHostAgents(cfg, os.Getenv); err != nil {
		return nil, err
	}
	a := &App{opts: opts, log: log, base: base, overlay: map[string]any{}, summaries: map[store.SummaryKey]int{}, started: time.Now().UTC(), drainCh: make(chan struct{})}
	a.dataDir = DataDir(cfg, opts.DataDir)
	if cfg, err = a.openStore(ctx, cfg); err != nil {
		return nil, err
	}
	a.cfg.Store(cfg)
	if err := a.prepareServices(ctx, cfg); err != nil {
		return nil, err
	}
	if err := a.buildEngines(ctx, cfg); err != nil {
		return nil, err
	}
	if err := a.openRules(ctx, cfg); err != nil {
		return nil, err
	}
	if err := a.wireManagement(ctx, cfg); err != nil {
		return nil, err
	}
	// Last: the mesh listener is bound and held from here on.
	if err := a.openCluster(cfg); err != nil {
		return nil, err
	}
	a.registerDefaultComponents()
	a.Gate.SetReady(true)
	return a, nil
}

func boolf(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// ruleHits are the rule hits of the last 24 h and the requests of that
// window, for the rule lists.
func (a *App) ruleHits(now time.Time) (map[string]int64, int64) {
	if a.Gate == nil || a.Gate.Counters == nil {
		return map[string]int64{}, 0
	}
	return a.Gate.Counters.Hits.Rules(now), a.Gate.Counters.Rolling.Sum(stats.Requests, 24*time.Hour, now)
}

// allowListed runs in ReloadAllow after the entries are read (a variable
// for tests).
var allowListed = func() {}

// ReloadAllow loads config and stored allowlist entries into the matcher.
//
// The version is read before the entries. An entry that is stored while
// the entries are read then has a version the matcher does not hold, and
// the loop "allowlist-reload" loads again. Read after them, the version
// covered an entry the matcher never got, and nothing loaded it until the
// next change. One reload runs at a time, so an older list cannot be set
// over a newer one.
func (a *App) ReloadAllow(ctx context.Context) error {
	a.allowReloadMu.Lock()
	defer a.allowReloadMu.Unlock()
	version := a.Store.AllowVersion(ctx)
	var entries []store.AllowEntry
	for i, e := range a.Config().Allowlist {
		entries = append(entries, store.AllowEntry{ID: fmt.Sprintf("cfg-%d", i+1), IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
			Level: e.Level, Expires: e.Expires, CreatedAt: a.started, Source: "config"})
	}
	stored, err := a.Store.ListAllow(ctx)
	if err != nil {
		return err
	}
	entries = append(entries, stored...)
	entries = append(entries, a.loadWebsiteAllow(ctx)...)
	allowListed()
	for _, e := range a.Allow.Set(entries) {
		a.log.Warn("allowlist entry skipped", "err", e)
	}
	a.allowVersion.Store(version)
	a.dropAllowlistedBlocks()
	return nil
}

func (a *App) addSummary(outcome, country string, t time.Time) {
	k := store.SummaryKey{Hour: t.Unix() / 3600, Outcome: outcome, Country: country}
	a.sumMu.Lock()
	a.summaries[k]++
	a.sumMu.Unlock()
}

func (a *App) flushSummaries(ctx context.Context) {
	// The timer and shutdown may overlap. Only hold sumMu for the swap,
	// never while waiting for SQLite on the request path.
	a.sumFlushMu.Lock()
	defer a.sumFlushMu.Unlock()
	a.sumMu.Lock()
	fresh := a.summaries
	a.summaries = map[store.SummaryKey]int{}
	a.sumMu.Unlock()
	// Keep at most one failed interval. Retry it separately so a persistent
	// outage cannot accumulate an unbounded history or lose fresh counts.
	if len(a.sumRetry) > 0 {
		if _, err := a.Store.AddSummaries(ctx, a.sumRetry); err != nil {
			a.log.Error("summary retry failed, dropping previous interval", "err", err)
			a.summariesDropped(a.sumRetry)
		}
		a.sumRetry = nil
	}
	if retry, err := a.Store.AddSummaries(ctx, fresh); err != nil {
		if retry {
			a.sumRetry = fresh
		} else {
			// The commit was tried and its outcome is not known. Writing
			// the interval again could count it twice, so it is given up.
			a.summariesDropped(fresh)
		}
		a.log.Error("write summaries", "err", err, "retry_pending", retry)
	}
}

// summariesDropped counts the requests of an interval that is given up.
func (a *App) summariesDropped(s map[store.SummaryKey]int) {
	if a.Metrics == nil {
		return
	}
	n := 0
	for _, c := range s {
		n += c
	}
	a.Metrics.SummaryCountsDropped.Add(float64(n))
}

// Retention applies the retention settings once: age retention, the
// bounded tables and one size-cap pass (ADR-0011).
func (a *App) Retention(ctx context.Context) {
	c := a.Config().Retention
	res, err := a.Store.ApplyRetention(ctx, time.Now().UTC(), store.Retention{RawIPDays: c.RawIPDays, EventsDays: c.EventsDays, MaxSizeMB: c.MaxSizeMB, SummariesDays: c.SummariesDays,
		Expired: a.allowExpired}, dashboard.TruncateBody)
	if err != nil {
		a.log.Error("retention", "err", err)
		return
	}
	calls := 0
	if res.Cap != nil {
		calls = res.Cap.Calls
		a.noteCap(res.Cap, time.Now())
	}
	a.retainAudit(ctx)
	a.auditTokensExpired(ctx)
	if res.Truncated+res.Deleted+res.DeletedSize+calls+res.KeptBlocks+res.Allow > 0 {
		a.log.Info("retention applied", "ip_truncated", res.Truncated, "deleted_age", res.Deleted, "deleted_size", res.DeletedSize, "agent_calls_trimmed", calls,
			"kept_blocks_ended", res.KeptBlocks, "allowlist_expired", res.Allow)
	}
}

// noteCap keeps the outcome of a size-cap pass for the hint
// store_cap_unreachable and logs at most one warning per hour while the cap
// cannot be reached.
func (a *App) noteCap(r *store.CapResult, now time.Time) {
	a.capUnreachable.Store(r.Unreachable)
	if r.Unreachable && now.Sub(a.capWarnedAt) >= time.Hour {
		a.capWarnedAt = now
		a.log.Warn("schild.db stays above retention.max_size_mb: every value class is at its floor of newest rows (store_cap_unreachable)",
			"used_bytes", r.UsedAfter, "cap_bytes", r.CapBytes)
	}
}

// retentionLoop runs Retention (age retention, bounded tables, size cap)
// at start and every 10 minutes, and a size-cap pass alone as soon as the
// writers wrote a tenth of the cap (storage.CheckDue, ADR-0011).
func (a *App) retentionLoop(ctx context.Context) {
	sched := store.NewCapScheduler(a.Store)
	check := func() {
		now := time.Now()
		maxMB := a.Config().Retention.MaxSizeMB
		if !sched.Due(now, maxMB) {
			return
		}
		full := sched.Full(now)
		sched.Ran(now)
		if full {
			a.Retention(ctx)
			return
		}
		res, err := a.Store.SizeCap(ctx, maxMB)
		if err != nil {
			a.log.Error("size cap", "err", err)
			return
		}
		a.noteCap(res, time.Now())
		if n := res.Total(); n > 0 {
			a.log.Info("size cap applied", "deleted_size", n-res.Calls, "agent_calls_trimmed", res.Calls, "used_bytes", res.UsedAfter, "cap_bytes", res.CapBytes)
		}
	}
	check()
	every(ctx, time.Second, check)
}

// Loops starts the background goroutines (no listeners).
func (a *App) Loops(ctx context.Context) {
	// The crowdsec rules update in the background and never block request
	// handling (FEAT-02).
	a.Repos.Hub().AroundCheck(func(ctx context.Context, check func()) {
		a.auditRulesLoaded(ctx, rules.RepoCrowdsec, "system:hub_update", check)
	})
	a.startComponents(ctx)
	a.startCluster(ctx)
	if a.Cluster == nil {
		// A gateway of a group starts this look with its group (startSharedState).
		a.goLoop(ctx, "routes", tick(routesLookEvery, a.syncRoutes))
	}
	a.startJobs(ctx)
	a.Allow.RefreshDNS(ctx)
	a.loopsStarted.Store(true)
}

// LoopsStarted reports whether Loops has returned: the fields it sets, such
// as Cluster, do not change after that. Run calls Loops in its own
// goroutine, so a caller that reads these fields while Run starts waits for
// this first.
func (a *App) LoopsStarted() bool { return a.loopsStarted.Load() }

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

// Run starts everything and blocks until ctx ends, then shuts down.
func (a *App) Run(ctx context.Context) error {
	cfg := a.Config()
	inner, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.Loops(inner)
	if a.setupCode != "" && *cfg.Dashboard.Enabled {
		// One line, so `grep setup_code` on the log finds everything needed.
		a.log.Warn("FIRST START: the dashboard has no password yet. Open dashboard_url (from your own machine through ssh -L, see docs) and set one with setup_code. Show the code again: schild dashboard setup-code",
			"setup_code", a.setupCode, "dashboard_url", DashboardURL(cfg.Listen.Dashboard, cfg.Dashboard.TLS.On()), "dashboard", cfg.Listen.Dashboard)
	}
	if a.resetPending {
		a.log.Warn("dashboard: access was reset on the host. Set a new password with the one-time setup code shown by schild dashboard reset-password",
			"dashboard", cfg.Listen.Dashboard)
	}
	WarnDashboardExposed(a.log, cfg)
	WarnMetricsExposed(a.log, cfg)
	var servers []*http.Server
	var startErr error
	errc := make(chan error, 4)
	if !a.opts.NoListeners {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("GET /metrics", a.Metrics.Handler())
		metricsMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
		metricsMux.HandleFunc("GET /readyz", a.readiness)
		ms := &http.Server{Addr: cfg.Listen.Metrics, Handler: metricsMux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		servers = append(servers, ms)
		go func() { errc <- listenMetrics(ms, a.log) }()
		if cfg.Listen.Health != "" {
			hs := &http.Server{Addr: cfg.Listen.Health, Handler: a.HealthHandler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
			servers = append(servers, hs)
			go func() { errc <- listenHealth(hs) }()
		}
		if *cfg.Dashboard.Enabled {
			ds := &http.Server{Addr: cfg.Listen.Dashboard, Handler: a.Dashboard.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
			servers = append(servers, ds)
			go func() { errc <- listenDashboard(ds, cfg.Dashboard.TLS, a.log) }()
		}
		a.startAgentListener(func(srv *http.Server) { servers = append(servers, srv) })
		a.startAgentAPI(inner)
		a.startIntegrationAPI()
		// A start that is refused here (another gate bound, a Caddyfile
		// schild does not accept, a port in use) ends like a run: loops
		// stopped, events flushed, stores closed. Returning at once left
		// the loops writing into the data directory behind Run's back.
		release, err := caddymod.Bind(a.Gate)
		if err != nil {
			startErr = err
		} else {
			defer release()
			defer caddymod.BindConns(a.Conns)()
			if a.GroupFiles != nil {
				// The storage module of the Caddyfile hands certificates
				// to the group through it (ADR-0010).
				defer caddymod.BindGroup(a.GroupFiles)()
			}
			startErr = a.startCaddy(cfg)
		}
	}
	runErr := startErr
	if startErr == nil {
		select {
		case <-ctx.Done():
		case <-a.drainCh:
		case runErr = <-errc:
		}
		if runErr == nil {
			a.leaveTraffic()
		}
		a.log.Info("schild stopping")
	}
	if !a.opts.NoListeners {
		a.ingress.stop()
		_ = caddymod.Stop()
	}
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	a.stopAgentAPI()
	a.stopIntegrationAPI()
	a.Events.Flush(sctx)
	a.flushSummaries(sctx)
	cancel()
	if !a.waitLoops(5 * time.Second) {
		a.log.Warn("background loops still running at shutdown; closing the stores anyway")
	}
	a.cleanupComponents()
	if a.Cluster != nil {
		a.Cluster.Close()
	}
	a.closeAudit()
	_ = a.Store.Close()
	return runErr
}

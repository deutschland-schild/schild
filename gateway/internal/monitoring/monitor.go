// Package monitoring is the traffic and server monitoring of `schild run`
// (MVP-21, contracts v0.4, DECISIONS D33): exact counters of every request
// that reaches the schild handler, host samples from /proc and /sys every
// 10 s, three fixed rings in <storage.path>/metrics.db, health hints, and the
// read handlers of the dashboard tag `monitoring` (also served by the agent
// API). Aggregates only: no IP address, client key, keyed hash or sketch is
// ever written or returned.
//
// Request path (Record): no allocation for a request whose path, ASN,
// referrer and rules are already in the per-second top tables; nothing
// blocks on the aggregation or on metrics.db.
package monitoring

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/sites"
)

// Internals are schild's own queues and stores (SchildInternals), read at
// every host sample.
type Internals struct {
	EventQueueUsed, EventQueueCapacity int64
	// EventsDroppedTotal is a counter since process start.
	EventsDroppedTotal          int64
	EvalSlotsUsed, EvalSlotsMax int64
	StoreBytes, StoreMaxBytes   int64
	// StoreCapUnreachable: the last size-cap pass stopped above the cap
	// (hint store_cap_unreachable, D38).
	StoreCapUnreachable bool
}

// Config of the monitor.
type Config struct {
	StoragePath string
	Keep        config.MonitoringKeep
	Websites    config.MonitoringWebsites
	Sampler     SamplerConfig
	// Internals: full false is the cheap per-second part (queue, slots);
	// full true adds the store sizes (every 10 s).
	Internals func(full bool) Internals
	Log       *slog.Logger
	// Sites maps requests to websites (D36): per-website counters in every
	// ring, top lists in the 10 min ring. nil: no per-website numbers.
	Sites *sites.Registry
	// Requests is the MVP-22 request ring (nil: off). The recorder hands
	// every request to it; filters the rings cannot answer within its
	// window come from it.
	Requests *reqring.Ring
}

// Monitor collects, aggregates, stores and serves the monitoring data.
type Monitor struct {
	cfg   Config
	rec   *recorder
	store *ringStore
	// nodes: the ring stores of the other members of a group (nodes.go).
	nodes   nodeSet
	sampler *sampler
	// sampleMu serialises Sample: the sampler keeps the previous reading
	// for its rates, and Snapshot samples on the HTTP goroutine until the
	// sampler loop's first sample is there.
	sampleMu sync.Mutex
	rings    []cm.Ring
	started  time.Time
	log      *slog.Logger

	mu      sync.Mutex
	sec     *accum // scratch per second
	total   *accum // since start (Prometheus)
	a10     *accum
	a1m     *accum
	a10m    *accum
	v10     *valAgg
	v1m     *valAgg
	v10m    *valAgg
	window  [60]secStat // rolling 60 s for MonitoringNow
	winPos  int
	winN    int
	tenS    [360]tenStat // rolling hour of 10 s steps for hints
	tenPos  int
	tenN    int
	live    [cm.LiveRingSeconds]liveEntry
	livePos int
	subs    map[chan []byte]struct{}
	partial [3]bool
	// runLost: the process before this one stopped hard (run state
	// "running" at start), so the part of the first buckets before the
	// start may miss answered requests (gap_kind lost, else restart).
	runLost bool
	// base10m is the stored row of the 10 min bucket this process started
	// in (a minute checkpoint or a shutdown write of the process before);
	// checkpoints and the final write of that bucket add it (resume).
	base10m   *cm.MetricBucket
	baseStart time.Time
	lastSec   int64
	hints     *hintState
	site      siteState
	dropped   []dropPoint
	lastDrop  int64
	ticked    bool // a second was closed (flush has something to write)
	// disk: storage_budget and disk_fill_projection inputs (D38).
	disk diskState
	// audit: audit_stuck and audit_size inputs (contracts/audit.md).
	audit auditState

	// botVerify: bot verification runs (MVP-22; TrafficBreakdown.bot_verification).
	botVerify atomic.Bool

	last      atomic.Pointer[sample]
	writes    chan writeJob
	degraded  atomic.Int64 // unix second of the last skipped sample or write
	closeOnce sync.Once
	cancel    context.CancelFunc
	done      chan struct{}
}

type secStat struct {
	sec    int64
	c      [nCounters]int64
	hist   [nHist][cm.HistogramBuckets]int64
	unique hll
}

type tenStat struct {
	sec int64
	c   [nCounters]int64
	up  [cm.HistogramBuckets]int64
}

type liveEntry struct {
	sec  int64
	data []byte
}

type writeJob struct {
	ring  cm.Ring
	start time.Time
	b     cm.MetricBucket
	// replace: the bucket replaces the stored row (the 10 min ring, whose
	// earlier part is already in b, see base10m); else a partial bucket is
	// merged with a stored row of the same start (putMerging).
	replace bool
	// checkpoint: a minute checkpoint of the 10 min bucket in progress.
	checkpoint bool
}

type dropPoint struct {
	at time.Time
	n  int64
}

// ErrOff is returned by operations while monitoring.enabled is false.
var ErrOff = errors.New("monitoring off")

// New opens metrics.db and returns a monitor; Start runs it.
func New(cfg Config, now time.Time) (*Monitor, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	k := cfg.Keep
	if k.TenSecondsHours == 0 {
		k = config.MonitoringKeep{TenSecondsHours: config.DefaultKeepTenSecondsHours, MinuteHours: config.DefaultKeepMinuteHours, TenMinuteDays: config.DefaultKeepTenMinuteDays}
	}
	rings := cm.Rings(k.TenSecondsHours, k.MinuteHours, k.TenMinuteDays)
	st, err := openRingStore(cfg.StoragePath+"/metrics.db", rings)
	if err != nil {
		return nil, err
	}
	maxTracked := cfg.Websites.MaxTracked
	if maxTracked <= 0 {
		maxTracked = config.DefaultWebsitesMaxTracked
	} else if maxTracked > config.MaxWebsitesMaxTracked {
		maxTracked = config.MaxWebsitesMaxTracked
	}
	slots := maxTracked + 1
	siteTopK := cm.SiteTopK
	switch cfg.Websites.TopLists {
	case config.SiteTopListsOff:
		siteTopK = 0
	case config.SiteTopListsSmall:
		siteTopK = 4
	}
	m := &Monitor{cfg: cfg, rec: newRecorderWithSites(now, slots, siteTopK), store: st, rings: rings, started: now.UTC(), log: cfg.Log,
		sec: newAccum(false, 0, slots), total: newAccum(false, 0, slots), a10: newAccum(false, 0, slots), a1m: newAccum(true, 2*cm.TopK, slots), a10m: newAccum(true, 2*cm.TopK, slots),
		v10: newValAgg(), v1m: newValAgg(), v10m: newValAgg(), subs: map[chan []byte]struct{}{}, partial: [3]bool{true, true, true},
		hints: newHintState(), writes: make(chan writeJob, 64), done: make(chan struct{})}
	m.a10m.siteTop = siteTopK > 0
	m.a10m.siteTopK = siteTopK
	m.a10m.siteTopActiveCap = cfg.Websites.TopListsActiveCap
	m.site.ensure(slots)
	m.rec.sites = cfg.Sites
	m.rec.ring = cfg.Requests
	m.site.dayNum = now.Unix() / 86400
	if cfg.Sampler.Started.IsZero() {
		cfg.Sampler.Started = now
	}
	cfg.Sampler.StoragePath = cfg.StoragePath
	m.sampler = newSampler(cfg.Sampler)
	m.runLost = st.swapRunState(runStateRunning) == runStateRunning
	st.addStart(now, !m.runLost)
	m.lastSec = now.Unix()
	// Resume the 10 min bucket in progress from its stored row (minute
	// checkpoint or shutdown write).
	r := rings[2]
	m.baseStart = r.Start(now)
	if err := st.read(r, m.baseStart, m.baseStart, readAll, func(t time.Time, b *cm.MetricBucket) {
		if t.Equal(m.baseStart) {
			m.base10m = b
		}
	}); err != nil {
		ratelog.Warn(m.log, "monitoring: metrics.db read of the bucket in progress failed", "err", err)
	}
	return m, nil
}

// SetBotVerification records whether claimed bots are verified (MVP-22).
func (m *Monitor) SetBotVerification(on bool) { m.botVerify.Store(on) }

// BotVerification reports whether claimed bots are verified.
func (m *Monitor) BotVerification() bool { return m != nil && m.botVerify.Load() }

// Rings returns the configured rings.
func (m *Monitor) Rings() []cm.Ring { return m.rings }

// Started is the process start the monitor knows.
func (m *Monitor) Started() time.Time { return m.started }

// Record counts one finished request (request path; never blocks on I/O).
func (m *Monitor) Record(q *Req) {
	if m == nil {
		return
	}
	m.rec.record(q)
}

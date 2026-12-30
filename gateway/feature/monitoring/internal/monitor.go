package internal

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/internal/host_sampler"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/internal/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// Monitor makes buckets of the counted requests and the samples of the server, stores
// them and answers questions about them. It outlives a reload.
type Monitor struct {
	// dependencies
	cfg MonitorConfig
	log *slog.Logger

	// instantiated
	recorder *recorder
	store    *ringStore
	sampler  *host_sampler.HostSampler
	rings    []cm.Ring
	started  time.Time

	// state
	nodes nodeSet // the other members of a group
	// sampleMu serialises Sample: the sampler keeps the previous reading
	// for its rates, and Snapshot samples on the HTTP goroutine until the
	// sampler loop's first sample is there.
	sampleMu sync.Mutex

	mu              sync.Mutex
	currentSecond   *trafficAccumulator // used anew each second
	sinceStart      *trafficAccumulator // for Prometheus
	open10s         *trafficAccumulator
	open1m          *trafficAccumulator
	open10m         *trafficAccumulator
	values10s       *host_sampler.HostValues
	values1m        *host_sampler.HostValues
	values10m       *host_sampler.HostValues
	window          [60]secondCounts // rolling 60 s for MonitoringNow
	windowPos       int
	windowFilled    int
	lastHour        [360]tenSecondCounts // rolling hour of 10 s steps for hints
	lastHourPos     int
	lastHourFilled  int
	liveTicks       [cm.LiveRingSeconds]liveTickEntry
	liveTicksPos    int
	liveSubscribers map[chan []byte]struct{}
	partial         [3]bool
	// runLost: the process before this one stopped hard (run state
	// "running" at start), so the part of the first buckets before the
	// start may miss answered requests (gap_kind lost, else restart).
	runLost bool
	// resumedBucket is the stored row of the 10 min bucket this process started
	// in (a minute checkpoint or a shutdown write of the process before);
	// checkpoints and the final write of that bucket add it (resume).
	resumedBucket       *cm.MetricBucket
	resumedBucketStart  time.Time
	lastSec             int64
	hints               *healthHints
	siteHistories       siteHistories
	websites            *slotsOfRunningWebsites
	eventsDroppedPoints []dropPoint
	lastEventsDropped   int64
	ticked              bool // a second was closed (flush has something to write)
	// diskHintInputs: storage_budget and disk_fill_projection inputs (ADR-0011).
	diskHintInputs diskHintInputs
	// auditHintInputs: audit_stuck and audit_size inputs (contracts/audit.md).
	auditHintInputs auditHintInputs

	lastSample atomic.Pointer[host_sampler.HostSample]
	writes     chan bucketWrite
	degraded   atomic.Int64 // unix second of the last skipped sample or write
	closeOnce  sync.Once
	cancel     context.CancelFunc
	done       chan struct{}
}

type MonitorConfig struct {
	StoragePath string
	Keep        config.KeepConfig
	Websites    config.WebsitesConfig
	Sampler     host_sampler.HostSamplerConfig
	// Internals: full false is the cheap per-second part (queue, slots);
	// full true adds the store sizes (every 10 s).
	Internals func(full bool) GatewayInternals
	Log       *slog.Logger
	// RunningWebsites are the websites of the config that runs (FEAT-04): counters of each
	// in every ring, top lists in the 10 min ring. nil: no per-website numbers.
	RunningWebsites func() *modules.WebsitesOfConfig
	// RequestRing is the request ring (FEAT-11); nil: off. The recorder hands
	// every request to it; filters the rings cannot answer within its
	// window come from it.
	RequestRing *request_ring.RequestRing
}

// GatewayInternals are schild's own queues and stores (SchildInternals), read at
// every host sample.
type GatewayInternals struct {
	EventQueueUsed, EventQueueCapacity int64
	// EventsDroppedTotal is a counter since process start.
	EventsDroppedTotal          int64
	EvalSlotsUsed, EvalSlotsMax int64
	StoreBytes, StoreMaxBytes   int64
	// StoreCapUnreachable: the last size-cap pass stopped above the cap
	// (hint store_cap_unreachable, ADR-0011).
	StoreCapUnreachable bool
}

type secondCounts struct {
	sec    int64
	c      [nCounters]int64
	hist   [nHist][cm.HistogramBuckets]int64
	unique clientSketch
}

type tenSecondCounts struct {
	sec int64
	c   [nCounters]int64
	up  [cm.HistogramBuckets]int64
}

type liveTickEntry struct {
	sec  int64
	data []byte
}

type bucketWrite struct {
	ring  cm.Ring
	start time.Time
	b     cm.MetricBucket
	// replace: the bucket replaces the stored row (the 10 min ring, whose
	// earlier part is already in b, see resumedBucket); else a partial bucket is
	// merged with a stored row of the same start (putMerging).
	replace bool
	// checkpoint: a minute checkpoint of the 10 min bucket in progress.
	checkpoint bool
}

type dropPoint struct {
	at time.Time
	n  int64
}

// NewMonitor opens metrics.db and returns a monitor; Start runs it.
func NewMonitor(cfg MonitorConfig, now time.Time) (*Monitor, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	rings := ringsOf(cfg.Keep)
	st, err := openRingStore(cfg.StoragePath+"/metrics.db", rings)
	if err != nil {
		return nil, err
	}
	maxTracked := maxTrackedOf(cfg.Websites)
	slots := maxTracked + 1
	siteTopK := websiteTopK(cfg.Websites)
	m := &Monitor{cfg: cfg, recorder: newRecorder(now, slots, siteTopK), store: st, rings: rings, started: now.UTC(), log: cfg.Log,
		currentSecond: newTrafficAccumulator(false, 0, slots), sinceStart: newTrafficAccumulator(false, 0, slots), open10s: newTrafficAccumulator(false, 0, slots), open1m: newTrafficAccumulator(true, 2*cm.TopK, slots), open10m: newTrafficAccumulator(true, 2*cm.TopK, slots),
		values10s: host_sampler.NewHostValues(), values1m: host_sampler.NewHostValues(), values10m: host_sampler.NewHostValues(), liveSubscribers: map[chan []byte]struct{}{}, partial: [3]bool{true, true, true},
		hints: newHealthHints(), writes: make(chan bucketWrite, 64), done: make(chan struct{})}
	m.open10m.siteTop = siteTopK > 0
	m.open10m.siteTopK = siteTopK
	m.open10m.siteTopActiveCap = cfg.Websites.TopListsActiveCap
	m.siteHistories.ensure(slots)
	m.websites = newSlotsOfRunningWebsites(cfg.RunningWebsites, maxTracked)
	m.recorder.websites = m.websites
	m.recorder.requestRing = cfg.RequestRing
	m.siteHistories.dayNum = now.Unix() / 86400
	if cfg.Sampler.Started.IsZero() {
		cfg.Sampler.Started = now
	}
	cfg.Sampler.StoragePath = cfg.StoragePath
	m.sampler = host_sampler.NewHostSampler(cfg.Sampler)
	m.runLost = st.swapRunState(runStateRunning) == runStateRunning
	st.addStart(now, !m.runLost)
	m.lastSec = now.Unix()
	// Resume the 10 min bucket in progress from its stored row (minute
	// checkpoint or shutdown write).
	r := rings[2]
	m.resumedBucketStart = r.Start(now)
	if err := st.read(r, m.resumedBucketStart, m.resumedBucketStart, readAll, func(t time.Time, b *cm.MetricBucket) {
		if t.Equal(m.resumedBucketStart) {
			m.resumedBucket = b
		}
	}); err != nil {
		ratelog.Warn(m.log, "monitoring: metrics.db read of the bucket in progress failed", "err", err)
	}
	return m, nil
}

// Started is the process start the monitor knows.
func (m *Monitor) Started() time.Time { return m.started }

func (m *Monitor) record(q countedRequest) {
	m.recorder.record(&q)
}

var (
	_ monitoring.Monitor = (*Monitor)(nil)
	_ monitoring.Numbers = (*Monitor)(nil)
)

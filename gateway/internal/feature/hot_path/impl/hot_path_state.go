package impl

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// HotPathState outlives a reload: the gate with its counts and its queue of incidents, and
// the open connections. A request on its way belongs to it and to no config.
type HotPathState struct {
	Gate *gate.Gate
	// Connections bounds the open connections (ADR-0003).
	Connections *connlimit.Limiter

	memory  memlimit.Result
	metrics *metrics.Metrics // of the first config, see useMetrics
	dataDir string
	log     *slog.Logger
	// inForce and usesMetrics make sure that only the first config sets up the gate.
	inForce, usesMetrics sync.Once

	lifecycleLock  sync.Mutex // for all fields below
	startedConfigs int
	loops          background_loops.BackgroundLoops // from the first config that runs to the last
	endLoops       context.CancelFunc
}

// lastStopWait is how long the last Stop waits for the background work.
const lastStopWait = 5 * time.Second

// NewHotPathState makes the gate and its limits from the settings of the first config. A
// reload changes none of them but the mode and the waiting page.
func NewHotPathState(c modules.SchildCore) (*HotPathState, error) {
	cfg := c.Config()
	mem := memlimit.Apply()
	c.Log.Info("go memory limit", "limit_mib", mem.Limit>>20, "source", mem.Source, "total_mib", mem.Total>>20,
		"rule", mem.Rule, "headroom_mib", max(mem.Total-mem.Limit, 0)>>20)
	s := &HotPathState{memory: mem, metrics: metrics.NoMetrics.Metrics(), dataDir: c.DataDir, log: c.Log, loops: background_loops.BackgroundLoops{Log: c.Log}}
	bodies, requests := bodyLimits(cfg, mem, c.Log)
	s.Connections = s.newConnectionLimits(c, requests)
	s.Gate = gate.New(gate.Settings{Mode: cfg.Mode, Limits: waf.Limits{Body: int64(cfg.WAF.RequestBodyLimitBytes), Raw: cfg.WAF.RawBodyLimitBytes, Args: waf.DefaultLimits.Args, JSONDepth: waf.DefaultLimits.JSONDepth},
		Body: bodies, Requests: requests, EvalTimeout: time.Duration(cfg.WAF.EvalTimeoutMS) * time.Millisecond, Resolver: c.ForHotPath.Resolver})
	if err := setEvaluationLimits(s.Gate, cfg, mem, c.Log); err != nil {
		return nil, err
	}
	s.Gate.RulesOff = c.ForHotPath.RulesOff
	s.Gate.Events = c.Events
	s.Gate.Metrics = s.metrics
	s.Gate.Log = c.Log
	s.Gate.Counters = c.ForHotPath.Counters
	s.Gate.Exceptions = c.ForHotPath.Released
	s.Gate.Summary = c.ForHotPath.Summary
	s.Gate.Sites = c.Sites
	s.Gate.SetWaitingPage(cfg.WaitingPage.On()) // FEAT-03
	return s, nil
}

// useMetrics is called by every config. The metrics are the same in each, and requests
// already use them after the first.
func (s *HotPathState) useMetrics(m *metrics.Metrics) {
	s.usesMetrics.Do(func() { s.metrics, s.Gate.Metrics = m, m })
}

// Destruct has nothing to close: the last stop ended the background work.
func (*HotPathState) Destruct() error { return nil }

// start begins the background work with the first config. It goes on over every reload.
func (s *HotPathState) start(database *store.Store) {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs++; s.startedConfigs > 1 {
		return
	}
	var ctx context.Context
	ctx, s.endLoops = context.WithCancel(context.Background())
	s.loops.Start(ctx, "incidents", func(ctx context.Context) { s.Gate.RunIncidents(ctx, database) })
	s.loops.Start(ctx, "body-spool", s.measureSpool)
	s.loops.Start(ctx, "memory", s.watchMemory)
}

// stop ends the background work with the last config that started. The incidents that are
// still in the queue are stored before it returns.
func (s *HotPathState) stop() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs--; s.startedConfigs > 0 {
		return
	}
	s.endLoops()
	if left := s.loops.Wait(lastStopWait); left != nil {
		s.log.Warn("hot_path: background work does not end, the gateway goes on without it", "loops", left)
	}
}

func (s *HotPathState) netClass(address netip.Addr) string {
	if geo := s.Gate.Modules().Geo; geo != nil {
		return geo.Lookup(address).NetClass
	}
	return modules.UnknownGeo.NetClass
}

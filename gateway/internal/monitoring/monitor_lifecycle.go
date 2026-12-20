package monitoring

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
)

// Start runs the aggregation, the sampler and the writer until ctx ends.
func (m *Monitor) Start(ctx context.Context) {
	ctx, m.cancel = context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); m.writer(ctx) }()
	go func() { defer wg.Done(); m.samplerLoop(ctx) }()
	go func() { defer wg.Done(); m.tickLoop(ctx) }()
	go func() { wg.Wait(); close(m.done) }()
}

// Close stops the loops, writes the buckets that are still being collected
// (marked partial, see flush) and closes metrics.db.
func (m *Monitor) Close() error {
	var err error
	m.closeOnce.Do(func() {
		if m.cancel != nil {
			m.cancel()
			<-m.done
		}
		m.mu.Lock()
		ran := m.ticked
		m.mu.Unlock()
		if ran {
			m.flush()
		}
		m.store.swapRunState(runStateClean)
		err = m.store.close()
		m.closeNodes()
	})
	return err
}

// flush writes what a graceful shutdown would otherwise lose (FEAT-04 fix
// round 1, finding D.1): the queued writes and the 10 s, 1 min and 10 min
// buckets in progress, each marked partial. The next process merges its
// part of the same bucket into the stored one (putMerging), so a restart
// costs only the seconds the process was down, and the bucket stays
// partial (gap_kind restart) so no reader calls the range exact. After a
// crash nothing is flushed: the 10 s and 1 min buckets in progress are
// missing (a gap), the 10 min bucket keeps its last minute checkpoint
// (gap_kind lost, see checkpoint), and the next process resumes from it
// when it starts inside that bucket.
func (m *Monitor) flush() {
	for drained := false; !drained; {
		select {
		case j := <-m.writes:
			m.writeJob(j)
		default:
			drained = true
		}
	}
	m.mu.Lock()
	m.sec.reset()
	m.rec.swap(func(o *accum) {
		m.sec.merge(o)
		m.a1m.merge(o)
		m.a10m.merge(o)
	})
	m.a10.merge(m.sec)
	m.total.merge(m.sec)
	m.addDay(m.sec)
	last := time.Unix(m.lastSec, 0).UTC()
	var jobs []writeJob
	for i, ag := range []struct {
		a *accum
		v *valAgg
	}{{m.a10, m.v10}, {m.a1m, m.v1m}, {m.a10m, m.v10m}} {
		start := m.rings[i].Start(last)
		jobs = append(jobs, m.finishAt(i, start, true, ag.a, ag.v))
	}
	m.mu.Unlock()
	for _, j := range jobs {
		m.writeJob(j)
	}
}

func (m *Monitor) safe(what string, f func()) {
	defer func() {
		if p := recover(); p != nil {
			ratelog.Error(m.log, "monitoring: recovered (request handling is not affected)", "in", what, "panic", p)
			m.degraded.Store(time.Now().Unix())
		}
	}()
	f()
}

func (m *Monitor) tickLoop(ctx context.Context) {
	for {
		now := time.Now()
		next := now.Truncate(time.Second).Add(time.Second)
		t := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		m.safe("tick", func() { m.Tick(next) })
	}
}

func (m *Monitor) samplerLoop(ctx context.Context) {
	// Sample in the middle of each 10 s bucket so it is ready at its end.
	m.safe("sample", func() { m.Sample(time.Now()) })
	for {
		now := time.Now()
		next := now.Truncate(10 * time.Second).Add(5 * time.Second)
		if !next.After(now) {
			next = next.Add(10 * time.Second)
		}
		t := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		m.safe("sample", func() { m.Sample(next) })
	}
}

// Sample takes one host sample (exported for tests).
func (m *Monitor) Sample(now time.Time) {
	m.sampleMu.Lock()
	defer m.sampleMu.Unlock()
	s := m.sampler.take(now.UTC())
	if m.cfg.Internals != nil {
		in := m.cfg.Internals(true)
		si := &s.snap.Schild
		si.EventQueueUsed, si.EventQueueCapacity = in.EventQueueUsed, max(1, in.EventQueueCapacity)
		si.EvalSlotsUsed, si.EvalSlotsMax = in.EvalSlotsUsed, max(1, in.EvalSlotsMax)
		si.StoreBytes, si.StoreMaxBytes = in.StoreBytes, in.StoreMaxBytes
		si.StoreCapUnreachable = in.StoreCapUnreachable
		m.mu.Lock()
		if prev := m.lastDrop; in.EventsDroppedTotal >= prev {
			s.counters["schild.events_dropped"] = float64(in.EventsDroppedTotal - prev)
		}
		m.lastDrop = in.EventsDroppedTotal
		m.dropped = append(m.dropped, dropPoint{now, in.EventsDroppedTotal})
		for len(m.dropped) > 1 && now.Sub(m.dropped[0].at) > time.Hour {
			m.dropped = m.dropped[1:]
		}
		si.EventsDropped1h = in.EventsDroppedTotal - m.dropped[0].n
		m.mu.Unlock()
		if si.EventQueueCapacity > 0 {
			s.gauges["schild.event_queue_fill"] = clamp01(float64(si.EventQueueUsed) / float64(si.EventQueueCapacity))
		}
		s.gauges["schild.eval_slots_used"] = clamp01(float64(si.EvalSlotsUsed) / float64(si.EvalSlotsMax))
		s.gauges["schild.store_bytes"] = float64(si.StoreBytes)
	}
	s.snap.Schild.MetricsStoreBytes = m.store.sizeBytes()
	s.snap.Schild.SamplerMS = float64(s.took.Microseconds()) / 1000
	s.snap.Schild.SamplerBudgetMS = float64(samplerBudget.Milliseconds())
	s.gauges["schild.sampler_ms"] = s.snap.Schild.SamplerMS
	if s.took > samplerBudget {
		m.degraded.Store(now.Unix())
	}
	m.last.Store(s)
	m.refreshProjection(now.UTC())
	m.mu.Lock()
	m.v10.add(s)
	m.v1m.add(s)
	m.v10m.add(s)
	m.mu.Unlock()
}

// Tick closes the second that ends at now (exported for tests).
func (m *Monitor) Tick(now time.Time) {
	sec := now.Unix() // the second [sec-1, sec) ended
	m.mu.Lock()
	m.sec.reset()
	m.rec.swap(func(o *accum) {
		m.sec.merge(o)
		m.a1m.merge(o)
		m.a10m.merge(o)
	})
	m.a10.merge(m.sec)
	m.total.merge(m.sec)
	m.addDay(m.sec)
	// Rolling minute.
	w := &m.window[m.winPos]
	w.sec, w.c, w.hist = sec-1, m.sec.c, m.sec.hist
	w.unique = m.sec.unique
	m.winPos = (m.winPos + 1) % len(m.window)
	m.winN = min(m.winN+1, len(m.window))
	tick := m.liveTick(sec-1, m.sec)
	if sec%10 == 0 {
		if s := m.last.Load(); s != nil {
			n := s.now
			tick.Server = &n
		}
	}
	data, _ := json.Marshal(tick)
	m.live[m.livePos] = liveEntry{sec - 1, data}
	m.livePos = (m.livePos + 1) % len(m.live)
	for ch := range m.subs {
		select {
		case ch <- data:
		default: // a slow subscriber misses a tick; it can resume with Last-Event-ID
		}
	}
	var jobs []writeJob
	if sec%10 == 0 {
		t := &m.tenS[m.tenPos]
		t.sec, t.c, t.up = sec-10, m.a10.c, m.a10.hist[hUpstream]
		m.tenPos = (m.tenPos + 1) % len(m.tenS)
		m.tenN = min(m.tenN+1, len(m.tenS))
		m.pushTen(now, m.a10)
		jobs = append(jobs, m.finish(0, now, m.a10, m.v10))
		m.hints.evaluate(m, now)
	}
	if sec%60 == 0 {
		jobs = append(jobs, m.finish(1, now, m.a1m, m.v1m))
	}
	if sec%600 == 0 {
		jobs = append(jobs, m.finish(2, now, m.a10m, m.v10m))
	} else if sec%cm.CheckpointIntervalS == 0 {
		jobs = append(jobs, m.checkpoint(now))
	}
	m.rollDay(now)
	m.lastSec = sec
	m.ticked = true
	m.mu.Unlock()
	for _, j := range jobs {
		select {
		case m.writes <- j:
		default:
			m.degraded.Store(sec)
		}
	}
}

// finish builds the bucket of ring i that ends at now and resets it (mu held).
func (m *Monitor) finish(i int, now time.Time, a *accum, v *valAgg) writeJob {
	return m.finishAt(i, now.Add(-m.rings[i].Step), false, a, v)
}

// finishAt builds the bucket of ring i that starts at start and resets the
// accumulators (mu held); cut marks a bucket that ends early (shutdown).
func (m *Monitor) finishAt(i int, start time.Time, cut bool, a *accum, v *valAgg) writeJob {
	byStart := m.partial[i] || start.Before(m.started)
	degraded := m.degraded.Load() >= start.Unix()
	partial := cut || byStart || degraded
	m.partial[i] = false
	b := m.build(i, start, partial, a, v)
	if partial {
		// lost: a skipped sample or write, or the part before a start
		// after a hard stop; else an orderly stop or start (restart).
		b.GapKind = cm.GapRestart
		if degraded || byStart && m.runLost {
			b.GapKind = cm.GapLost
		}
	}
	if i == 2 {
		m.addBase(&b, start)
		m.base10m = nil
	}
	a.reset()
	v.reset()
	return writeJob{ring: m.rings[i], start: start, b: b, replace: i == 2}
}

// build returns the bucket of ring i starting at start from a and v
// without resetting them (mu held).
func (m *Monitor) build(i int, start time.Time, partial bool, a *accum, v *valAgg) cm.MetricBucket {
	r := m.rings[i]
	values, objects := v.values()
	b := a.bucket(start, r.Resolution, int(r.Step.Seconds()), partial, values, objects)
	b.Sites = a.siteBuckets(m.view(), m.site.day)
	if b.Clients.Unique != nil {
		d := m.site.dayAll.estimate()
		b.Clients.UniqueDay = &d
	}
	return b
}

// addBase adds the stored part of the 10 min bucket this process started
// in (base10m) to b (mu held).
func (m *Monitor) addBase(b *cm.MetricBucket, start time.Time) {
	if m.base10m != nil && m.baseStart.Equal(start) {
		mergeBucket(b, m.base10m)
	}
}

// checkpoint is the minute checkpoint of the running 10 min bucket
// (contracts v0.5, CheckpointIntervalS): the bucket as it stands, with
// the websites, their top lists and clients estimates, partial with
// gap_kind lost, written into its slot; the final write at the end of the
// bucket (or at an orderly shutdown) replaces it. After a hard stop the
// row stays, so at most the last minute is lost (mu held).
func (m *Monitor) checkpoint(now time.Time) writeJob {
	start := m.rings[2].Start(now.Add(-time.Second))
	b := m.build(2, start, true, m.a10m, m.v10m)
	m.addBase(&b, start)
	b.Partial, b.GapKind = true, cm.GapLost
	m.store.hide.Store(start.Unix())
	return writeJob{ring: m.rings[2], start: start, b: b, replace: true, checkpoint: true}
}

func (m *Monitor) writer(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-m.writes:
			m.writeJob(j)
		}
	}
}

func (m *Monitor) writeJob(j writeJob) {
	put := m.store.putMerging
	if j.replace {
		put = m.store.put
	}
	err := put(j.ring, j.start, &j.b)
	if j.replace && !j.checkpoint {
		// The final write replaced the checkpoint row: show it again.
		m.store.hide.CompareAndSwap(j.start.Unix(), 0)
	}
	if err != nil {
		ratelog.Warn(m.log, "monitoring: metrics.db write failed (request handling is not affected)", "err", err)
		m.degraded.Store(time.Now().Unix())
	}
}

func (m *Monitor) liveTick(sec int64, a *accum) cm.LiveTick {
	t := cm.LiveTick{T: ts(time.Unix(sec, 0)), Traffic: a.traffic(), LatencyTotalP95MS: a.quantile(hTotal, 0.95), LatencyOverheadP95MS: a.quantile(hOverhead, 0.95),
		Schild: m.liveSchild()}
	// v0.5 (FEAT-04): the websites of this second (Echtzeit per website).
	if v := m.view(); v != nil {
		for i, s := range a.sites {
			if s.used() && v.SlotName(i) != "" {
				t.Sites = append(t.Sites, cm.LiveSite{Site: v.SlotName(i), Requests: s.c[cRequests], Stopped: s.c[cStopped]})
			}
		}
	}
	return t
}

func (m *Monitor) liveSchild() *cm.LiveSchild {
	if m.cfg.Internals == nil {
		return nil
	}
	in := m.cfg.Internals(false)
	fill := 0.0
	if in.EventQueueCapacity > 0 {
		fill = clamp01(float64(in.EventQueueUsed) / float64(in.EventQueueCapacity))
	}
	return &cm.LiveSchild{EventQueueFill: fill, EvalSlotsUsed: int(in.EvalSlotsUsed), EvalSlotsMax: max(1, int(in.EvalSlotsMax))}
}

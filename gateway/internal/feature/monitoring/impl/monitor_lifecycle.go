package impl

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/host_sampler"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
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
			m.writeBucket(j)
		default:
			drained = true
		}
	}
	m.mu.Lock()
	m.currentSecond.reset()
	m.recorder.swap(func(o *trafficAccumulator) {
		m.currentSecond.merge(o)
		m.open1m.merge(o)
		m.open10m.merge(o)
	})
	m.open10s.merge(m.currentSecond)
	m.sinceStart.merge(m.currentSecond)
	m.addDay(m.currentSecond)
	last := time.Unix(m.lastSec, 0).UTC()
	var jobs []bucketWrite
	for i, ag := range []struct {
		a *trafficAccumulator
		v *host_sampler.HostValues
	}{{m.open10s, m.values10s}, {m.open1m, m.values1m}, {m.open10m, m.values10m}} {
		start := m.rings[i].Start(last)
		jobs = append(jobs, m.finishAt(i, start, true, ag.a, ag.v))
	}
	m.mu.Unlock()
	for _, j := range jobs {
		m.writeBucket(j)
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
	s := m.sampler.Take(now.UTC())
	if m.cfg.Internals != nil {
		in := m.cfg.Internals(true)
		si := &s.Snapshot.Schild
		si.EventQueueUsed, si.EventQueueCapacity = in.EventQueueUsed, max(1, in.EventQueueCapacity)
		si.EvalSlotsUsed, si.EvalSlotsMax = in.EvalSlotsUsed, max(1, in.EvalSlotsMax)
		si.StoreBytes, si.StoreMaxBytes = in.StoreBytes, in.StoreMaxBytes
		si.StoreCapUnreachable = in.StoreCapUnreachable
		m.mu.Lock()
		if prev := m.lastEventsDropped; in.EventsDroppedTotal >= prev {
			s.Counters["schild.events_dropped"] = float64(in.EventsDroppedTotal - prev)
		}
		m.lastEventsDropped = in.EventsDroppedTotal
		m.eventsDroppedPoints = append(m.eventsDroppedPoints, dropPoint{now, in.EventsDroppedTotal})
		for len(m.eventsDroppedPoints) > 1 && now.Sub(m.eventsDroppedPoints[0].at) > time.Hour {
			m.eventsDroppedPoints = m.eventsDroppedPoints[1:]
		}
		si.EventsDropped1h = in.EventsDroppedTotal - m.eventsDroppedPoints[0].n
		m.mu.Unlock()
		if si.EventQueueCapacity > 0 {
			s.Gauges["schild.event_queue_fill"] = clamp01(float64(si.EventQueueUsed) / float64(si.EventQueueCapacity))
		}
		s.Gauges["schild.eval_slots_used"] = clamp01(float64(si.EvalSlotsUsed) / float64(si.EvalSlotsMax))
		s.Gauges["schild.store_bytes"] = float64(si.StoreBytes)
	}
	s.Snapshot.Schild.MetricsStoreBytes = m.store.sizeBytes()
	s.Snapshot.Schild.SamplerMS = float64(s.Took.Microseconds()) / 1000
	s.Snapshot.Schild.SamplerBudgetMS = float64(host_sampler.SamplerBudget.Milliseconds())
	s.Gauges["schild.sampler_ms"] = s.Snapshot.Schild.SamplerMS
	if s.Took > host_sampler.SamplerBudget {
		m.degraded.Store(now.Unix())
	}
	m.lastSample.Store(s)
	m.refreshProjection(now.UTC())
	m.mu.Lock()
	m.values10s.Add(s)
	m.values1m.Add(s)
	m.values10m.Add(s)
	m.mu.Unlock()
}

// Tick closes the second that ends at now (exported for tests).
func (m *Monitor) Tick(now time.Time) {
	sec := now.Unix() // the second [sec-1, sec) ended
	m.mu.Lock()
	m.currentSecond.reset()
	m.recorder.swap(func(o *trafficAccumulator) {
		m.currentSecond.merge(o)
		m.open1m.merge(o)
		m.open10m.merge(o)
	})
	m.open10s.merge(m.currentSecond)
	m.sinceStart.merge(m.currentSecond)
	m.addDay(m.currentSecond)
	// Rolling minute.
	w := &m.window[m.windowPos]
	w.sec, w.c, w.hist = sec-1, m.currentSecond.counters, m.currentSecond.histograms
	w.unique = m.currentSecond.unique
	m.windowPos = (m.windowPos + 1) % len(m.window)
	m.windowFilled = min(m.windowFilled+1, len(m.window))
	tick := m.liveTick(sec-1, m.currentSecond)
	if sec%10 == 0 {
		if s := m.lastSample.Load(); s != nil {
			n := s.Now
			tick.Server = &n
		}
	}
	data, _ := json.Marshal(tick)
	m.liveTicks[m.liveTicksPos] = liveTickEntry{sec - 1, data}
	m.liveTicksPos = (m.liveTicksPos + 1) % len(m.liveTicks)
	for ch := range m.liveSubscribers {
		select {
		case ch <- data:
		default: // a slow subscriber misses a tick; it can resume with Last-Event-ID
		}
	}
	var jobs []bucketWrite
	if sec%10 == 0 {
		t := &m.lastHour[m.lastHourPos]
		t.sec, t.c, t.up = sec-10, m.open10s.counters, m.open10s.histograms[hUpstream]
		m.lastHourPos = (m.lastHourPos + 1) % len(m.lastHour)
		m.lastHourFilled = min(m.lastHourFilled+1, len(m.lastHour))
		m.pushTen(now, m.open10s)
		jobs = append(jobs, m.finish(0, now, m.open10s, m.values10s))
		m.hints.evaluate(m, now)
	}
	if sec%60 == 0 {
		jobs = append(jobs, m.finish(1, now, m.open1m, m.values1m))
	}
	if sec%600 == 0 {
		jobs = append(jobs, m.finish(2, now, m.open10m, m.values10m))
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
func (m *Monitor) finish(i int, now time.Time, a *trafficAccumulator, v *host_sampler.HostValues) bucketWrite {
	return m.finishAt(i, now.Add(-m.rings[i].Step), false, a, v)
}

// finishAt builds the bucket of ring i that starts at start and resets the
// accumulators (mu held); cut marks a bucket that ends early (shutdown).
func (m *Monitor) finishAt(i int, start time.Time, cut bool, a *trafficAccumulator, v *host_sampler.HostValues) bucketWrite {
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
		m.resumedBucket = nil
	}
	a.reset()
	v.Reset()
	return bucketWrite{ring: m.rings[i], start: start, b: b, replace: i == 2}
}

// build returns the bucket of ring i starting at start from a and v
// without resetting them (mu held).
func (m *Monitor) build(i int, start time.Time, partial bool, a *trafficAccumulator, v *host_sampler.HostValues) cm.MetricBucket {
	r := m.rings[i]
	values, objects := v.Values()
	b := a.bucket(start, r.Resolution, int(r.Step.Seconds()), partial, values, objects)
	b.Sites = a.siteBuckets(m.websites.now(), m.siteHistories.day)
	if b.Clients.Unique != nil {
		d := m.siteHistories.dayAll.estimate()
		b.Clients.UniqueDay = &d
	}
	return b
}

// addBase adds the stored part of the 10 min bucket this process started
// in (resumedBucket) to b (mu held).
func (m *Monitor) addBase(b *cm.MetricBucket, start time.Time) {
	if m.resumedBucket != nil && m.resumedBucketStart.Equal(start) {
		mergeBucket(b, m.resumedBucket)
	}
}

// checkpoint is the minute checkpoint of the running 10 min bucket
// (contracts v0.5, CheckpointIntervalS): the bucket as it stands, with
// the websites, their top lists and clients estimates, partial with
// gap_kind lost, written into its slot; the final write at the end of the
// bucket (or at an orderly shutdown) replaces it. After a hard stop the
// row stays, so at most the last minute is lost (mu held).
func (m *Monitor) checkpoint(now time.Time) bucketWrite {
	start := m.rings[2].Start(now.Add(-time.Second))
	b := m.build(2, start, true, m.open10m, m.values10m)
	m.addBase(&b, start)
	b.Partial, b.GapKind = true, cm.GapLost
	m.store.hide.Store(start.Unix())
	return bucketWrite{ring: m.rings[2], start: start, b: b, replace: true, checkpoint: true}
}

func (m *Monitor) writer(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-m.writes:
			m.writeBucket(j)
		}
	}
}

func (m *Monitor) writeBucket(j bucketWrite) {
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

func (m *Monitor) liveTick(sec int64, a *trafficAccumulator) cm.LiveTick {
	t := cm.LiveTick{T: timestamp(time.Unix(sec, 0)), Traffic: a.traffic(), LatencyTotalP95MS: a.quantile(hTotal, 0.95), LatencyOverheadP95MS: a.quantile(hOverhead, 0.95),
		Schild: m.liveSchild()}
	// v0.5 (FEAT-04): the websites of this second (Echtzeit per website).
	if v := m.websites.now(); v != nil {
		for i, s := range a.sites {
			if s.used() && v.name(i) != "" {
				t.Sites = append(t.Sites, cm.LiveSite{Site: v.name(i), Requests: s.counters[cRequests], Stopped: s.counters[cStopped]})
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

func clamp01(v float64) float64 { return max(0, min(1, v)) }

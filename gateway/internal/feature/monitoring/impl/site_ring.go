package impl

import (
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// v0.5 (FEAT-04): the per-website state in memory - the last hour of 10 s
// counters (website hints, status over 5 minutes), the last 5 minutes of
// histograms and client sketches (TrafficNow of a website, realtime), the
// day-long client sketches (unique_day) and the website hints. A slot is
// allocated the first time its website has traffic: at most
// a slot for each tracked website and _other x about 140 KiB.

const (
	siteHourSteps   = 360 // 10 s steps: 1 h
	siteRecentSteps = 30  // 10 s steps: 5 min
)

type siteStep struct {
	sec int64 // start of the 10 s step
	c   [nCounters]int64
}

type siteRecent struct {
	sec    int64
	hist   [nHist][cm.HistogramBuckets]int64
	unique clientSketch
}

type siteHistory struct {
	hour   [siteHourSteps]siteStep
	recent [siteRecentSteps]siteRecent
	pos    int // steps written
	hints  *healthHints
}

// push stores the 10 s step that starts at sec (mu held).
func (r *siteHistory) push(sec int64, s *siteAccumulator) {
	h := &r.hour[r.pos%siteHourSteps]
	h.sec, h.c = sec, s.counters
	rc := &r.recent[r.pos%siteRecentSteps]
	rc.sec, rc.hist, rc.unique = sec, s.histograms, s.unique
	r.pos++
}

// sum adds the counters of the steps that start at or after since.
func (r *siteHistory) sum(since int64) (c [nCounters]int64, n int) {
	for i := 0; i < min(r.pos, siteHourSteps); i++ {
		h := &r.hour[i]
		if h.sec < since {
			continue
		}
		for k, v := range h.c {
			c[k] += v
		}
		n++
	}
	return
}

// recentSum merges the histograms and sketches of the steps that start at
// or after since.
func (r *siteHistory) recentSum(since int64) (h [nHist][cm.HistogramBuckets]int64, u clientSketch, n int) {
	for i := 0; i < min(r.pos, siteRecentSteps); i++ {
		x := &r.recent[i]
		if x.sec < since {
			continue
		}
		for p := range x.hist {
			for k, v := range x.hist[p] {
				h[p][k] += v
			}
		}
		u.merge(&x.unique)
		n++
	}
	return
}

// siteHistories is the per-website state of the monitor (mu held for every
// access).
type siteHistories struct {
	rings  []*siteHistory
	day    []clientSketch
	dayAll clientSketch
	dayNum int64
}

func (s *siteHistories) ensure(n int) {
	if n <= len(s.rings) {
		return
	}
	rings := make([]*siteHistory, n)
	copy(rings, s.rings)
	s.rings = rings
	day := make([]clientSketch, n)
	copy(day, s.day)
	s.day = day
}

// pushTen stores the finished 10 s accumulator a (ends at now) per slot.
func (m *Monitor) pushTen(now time.Time, a *trafficAccumulator) {
	sec := now.Unix() - 10
	m.siteHistories.ensure(len(a.sites))
	for i, s := range a.sites {
		r := m.siteHistories.rings[i]
		if r == nil {
			if !s.used() {
				continue
			}
			r = &siteHistory{hints: newHealthHints()}
			m.siteHistories.rings[i] = r
		}
		if s == nil {
			var zero siteAccumulator
			r.push(sec, &zero)
			continue
		}
		r.push(sec, s)
	}
}

// addDay merges one second into the day-long sketches.
func (m *Monitor) addDay(a *trafficAccumulator) {
	m.siteHistories.dayAll.merge(&a.unique)
	m.siteHistories.ensure(len(a.sites))
	for i, s := range a.sites {
		if s.used() {
			m.siteHistories.day[i].merge(&s.unique)
		}
	}
}

// rollDay starts the day-long sketches over at a new UTC day (after the
// buckets of the old day are finished) and moves the seven-day filter of
// seen clients on, so "new" means not seen in the last seven days.
func (m *Monitor) rollDay(now time.Time) {
	d := now.Unix() / 86400
	if d == m.siteHistories.dayNum {
		return
	}
	m.siteHistories.dayNum = d
	m.recorder.seenClients.rotate(d)
	m.siteHistories.dayAll.reset()
	for i := range m.siteHistories.day {
		m.siteHistories.day[i].reset()
	}
}

// siteHints evaluates the website-scoped hints of every slot (mu held).
func (m *Monitor) siteHints(now time.Time) {
	v := m.websites.now()
	if v == nil {
		return
	}
	sec := now.Unix()
	for i, r := range m.siteHistories.rings {
		if r == nil {
			continue
		}
		name := v.name(i)
		if name == "" || name == websites.OtherSite {
			continue
		}
		r.hints.site = name
		c5, n5 := r.sum(sec - 300)
		h5, _, _ := r.recentSum(sec - 300)
		cH, nH := r.sum(sec - 3600)
		trafficHints(r.hints, now, c5, &h5[hUpstream], n5, cH, nH)
	}
}

// siteHintList returns the hints of one website, or of every website for
// noSlot (mu held).
func (m *Monitor) siteHintList(now time.Time, slot int) []cm.HealthHint {
	var out []cm.HealthHint
	for i, r := range m.siteHistories.rings {
		if r == nil || (slot != noSlot && i != slot) {
			continue
		}
		out = append(out, r.hints.list(now)...)
	}
	return out
}

// Tracked reports whether a website has numbers of its own.
func (m *Monitor) Tracked(id string) bool {
	slots := m.websites.now()
	return slots != nil && slots.tracked(id)
}

// Site returns the numbers of a website at now.
func (m *Monitor) Site(id string, now time.Time) monitoring.SiteNumbers {
	slots := m.websites.now()
	if slots == nil {
		return monitoring.SiteNumbers{}
	}
	return m.siteAt(slots.slotOf(id), now)
}

// siteAt is Site for a slot.
func (m *Monitor) siteAt(slot int, now time.Time) monitoring.SiteNumbers {
	if slot < 0 {
		return monitoring.SiteNumbers{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if slot >= len(m.siteHistories.rings) {
		return monitoring.SiteNumbers{}
	}
	r := m.siteHistories.rings[slot]
	if r == nil {
		return monitoring.SiteNumbers{}
	}
	newest := int64(0)
	for i := 0; i < min(r.pos, siteHourSteps); i++ {
		newest = max(newest, r.hour[i].sec)
	}
	c, n := r.sum(newest - 50)
	h, u, _ := r.recentSum(newest - 50)
	last, _ := r.sum(newest)
	// Always over 60 s, as the contract says (TrafficNow.window_s) and as
	// the server-wide numbers do. A ring has fewer than six steps in the
	// first minute after its website's first request; dividing by those
	// alone named a window of 10 to 50 s.
	tn := trafficNow(&c, &h, 60, last[cRequests])
	if n > 0 {
		e := u.estimate()
		tn.ClientsUnique = &e
	}
	c5, _ := r.sum(now.Unix() - websites.WindowS)
	out := monitoring.SiteNumbers{Now: &tn, HasData: true, Hints: r.hints.list(now),
		Window: websites.Traffic{Requests: c5[cRequests], Forwarded: c5[cForwarded], FailClosed: c5[cFailClosed], UpstreamErrors: c5[cUpstreamErrors],
			UpstreamTimeouts: c5[cUpstreamTimeouts], Status5xx: c5[cS5xx]}}
	return out
}

// recentOfSite returns the requests, stopped, would_block and distinct clients of
// a website slot over the last d (at most 5 minutes, 10 s steps).
func (m *Monitor) recentOfSite(slot int, d time.Duration, now time.Time) (req, stopped, would int64, visitors *int64) {
	if slot < 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if slot >= len(m.siteHistories.rings) {
		return
	}
	r := m.siteHistories.rings[slot]
	if r == nil {
		return
	}
	since := now.Unix() - int64(d/time.Second)
	c, _ := r.sum(since)
	_, u, n := r.recentSum(since)
	if n > 0 {
		e := u.estimate()
		visitors = &e
	}
	return c[cRequests], c[cStopped], c[cWouldBlock], visitors
}

// trafficNow builds a TrafficNow from counters over windowS seconds and the
// requests of the last 10 s.
func trafficNow(c *[nCounters]int64, h *[nHist][cm.HistogramBuckets]int64, windowS int, last10 int64) monitoring.TrafficNow {
	share := func(a, b int64) *float64 {
		if b == 0 {
			return nil
		}
		v := float64(a) / float64(b)
		return &v
	}
	w := float64(max(windowS, 1))
	return monitoring.TrafficNow{
		WindowS: max(windowS, 1), RequestsPerS: float64(c[cRequests]) / w, RequestsPerS10s: float64(last10) / 10,
		StoppedShare: share(c[cStopped], c[cRequests]), WouldBlockShare: share(c[cWouldBlock], c[cRequests]), FailClosed: c[cFailClosed],
		UpstreamErrorShare: share(c[cUpstreamErrors]+c[cUpstreamTimeouts], c[cForwarded]),
		LatencyTotalP50MS:  quantileOf(&h[hTotal], 0.5), LatencyTotalP95MS: quantileOf(&h[hTotal], 0.95),
		LatencyOverheadP95MS: quantileOf(&h[hOverhead], 0.95), LatencyUpstreamP95MS: quantileOf(&h[hUpstream], 0.95),
		BytesInPerS: float64(c[cBytesIn]) / w, BytesOutPerS: float64(c[cBytesOut]) / w,
	}
}

// siteNow is MonitoringNow of one website: its last 60 s, the server-wide
// hints and its own.
func (m *Monitor) siteNow(sel siteSelection, now time.Time) monitoring.MonitoringNow {
	out := monitoring.MonitoringNow{GeneratedAt: timestamp(now), StartedAt: timestamp(m.started), Site: sel.id, Traffic: monitoring.TrafficNow{WindowS: 60}}
	if !sel.none {
		if n := m.siteAt(sel.slot, now); n.Now != nil {
			out.Traffic = *n.Now
		}
	}
	m.mu.Lock()
	out.Hints = m.hints.list(now)
	if !sel.none {
		out.Hints = append(out.Hints, m.siteHintList(now, sel.slot)...)
	}
	m.mu.Unlock()
	if s := m.lastSample.Load(); s != nil {
		sn := s.Now
		out.Server = &sn
	}
	return out
}

// ServerHints returns the server-wide hints (HealthHint without site).
func (m *Monitor) ServerHints(now time.Time) []cm.HealthHint {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hints.list(now)
}

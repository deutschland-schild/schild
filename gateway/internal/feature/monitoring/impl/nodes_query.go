package impl

import (
	"strconv"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// nowLag is how far behind the clock the last 60 s of a group end: a 10 s
// bucket of another node arrives within the pull interval after it closed.
const nowLag = 20 * time.Second

// Now answers getMonitoringNow for the nodes of the view. This gateway
// alone answers from memory, as a single gateway does. The group, or one
// other member, answers from the 10 s ring: the last six buckets that
// every node had time to hand over, so the numbers end about 20 s ago.
// Hints and the host sample are those of this gateway and absent for
// another member.
func (v nodeView) Now(site string, now time.Time) (monitoring.MonitoringNow, error) {
	if !v.addsUpNodes() && !v.isOtherNode() {
		out, err := v.Monitor.Now(site, now)
		if err == nil {
			out.Cluster = v.Scope(now.Add(-time.Minute), now, now)
		}
		return out, err
	}
	sel, err := v.selectSite(site)
	if err != nil {
		return monitoring.MonitoringNow{}, err
	}
	out := monitoring.MonitoringNow{GeneratedAt: timestamp(now), Site: site, Traffic: monitoring.TrafficNow{WindowS: 60}, Hints: []cm.HealthHint{}}
	if !v.isOtherNode() {
		local, lerr := v.Monitor.Now(site, now)
		if lerr != nil {
			return monitoring.MonitoringNow{}, lerr
		}
		out.StartedAt, out.Hints, out.Server = local.StartedAt, local.Hints, local.Server
	}
	ring := v.rings[0]
	last := ring.Start(now.Add(-nowLag)).Add(-ring.Step)
	first := last.Add(-5 * ring.Step)
	out.Cluster = v.Scope(first, last.Add(ring.Step), now)
	if sel.none {
		return out, nil
	}
	parts := readSeries
	parts.only = sel.siteToRead()
	if !sel.whole {
		parts.core = coreSites
	}
	var sum cm.MetricBucket
	sum.Latency = cm.BucketLatency{Total: emptyHist(), Overhead: emptyHist(), Upstream: emptyHist()}
	var newest int64
	n := 0
	_ = v.readNodes(ring, first, last, parts, func(t time.Time, b *cm.MetricBucket) {
		sb := siteBucket(b, sel)
		if sb == nil {
			return
		}
		n++
		if t.Equal(last) {
			newest = sb.Traffic.Requests
		}
		sum.Traffic.Add(&sb.Traffic)
		mergeLatency(&sum.Latency, &sb.Latency)
		maxClients(&sum.Clients, &sb.Clients)
	})
	out.Traffic = trafficNowOf(&sum, newest)
	if n > 0 {
		out.Traffic.ClientsUnique = sum.Clients.Unique
	}
	return out, nil
}

// trafficNowOf is TrafficNow from the sum of the last six 10 s buckets;
// newest are the requests of the last of them.
func trafficNowOf(sum *cm.MetricBucket, newest int64) monitoring.TrafficNow {
	c := &sum.Traffic
	share := func(a, b int64) *float64 {
		if b == 0 {
			return nil
		}
		x := float64(a) / float64(b)
		return &x
	}
	q := func(h *cm.LatencyHistogram, p float64) *float64 {
		counts := map[int]int64{}
		for k, x := range h.Counts {
			if i, cerr := strconv.Atoi(k); cerr == nil {
				counts[i] = x
			}
		}
		x, ok := cm.Quantile(counts, p)
		if !ok {
			return nil
		}
		return &x
	}
	return monitoring.TrafficNow{
		WindowS: 60, RequestsPerS: float64(c.Requests) / 60, RequestsPerS10s: float64(newest) / 10,
		StoppedShare: share(c.Stopped, c.Requests), WouldBlockShare: share(c.WouldBlock, c.Requests), FailClosed: c.FailClosed,
		UpstreamErrorShare: share(c.UpstreamErrors+c.UpstreamTimeouts, c.Forwarded),
		LatencyTotalP50MS:  q(&sum.Latency.Total, 0.5), LatencyTotalP95MS: q(&sum.Latency.Total, 0.95),
		LatencyOverheadP95MS: q(&sum.Latency.Overhead, 0.95), LatencyUpstreamP95MS: q(&sum.Latency.Upstream, 0.95),
		BytesInPerS: float64(c.BytesIn) / 60, BytesOutPerS: float64(c.BytesOut) / 60,
	}
}

// GroupSitesNow returns the last 60 s of every website over the nodes of
// the group, by website id, from the 10 s ring (see nodeView.Now for the
// lag); nil on a single gateway, whose numbers come from memory.
func (m *Monitor) GroupSitesNow(now time.Time) map[string]*monitoring.TrafficNow {
	v := m.group()
	if !v.addsUpNodes() {
		return nil
	}
	ring := v.rings[0]
	last := ring.Start(now.Add(-nowLag)).Add(-ring.Step)
	first := last.Add(-5 * ring.Step)
	type acc struct {
		sum    cm.MetricBucket
		newest int64
	}
	sums := map[string]*acc{}
	_ = v.readNodes(ring, first, last, readSeries, func(t time.Time, b *cm.MetricBucket) {
		for i := range b.Sites {
			s := &b.Sites[i]
			a := sums[s.Site]
			if a == nil {
				a = &acc{}
				a.sum.Latency = cm.BucketLatency{Total: emptyHist(), Overhead: emptyHist(), Upstream: emptyHist()}
				sums[s.Site] = a
			}
			if t.Equal(last) {
				a.newest = s.Traffic.Requests
			}
			a.sum.Traffic.Add(&s.Traffic)
			if s.Latency != nil {
				mergeLatency(&a.sum.Latency, s.Latency)
			}
			if s.Clients != nil {
				maxClients(&a.sum.Clients, s.Clients)
			}
		}
	})
	out := make(map[string]*monitoring.TrafficNow, len(sums))
	for id, a := range sums {
		tn := trafficNowOf(&a.sum, a.newest)
		tn.ClientsUnique = a.sum.Clients.Unique
		out[id] = &tn
	}
	return out
}

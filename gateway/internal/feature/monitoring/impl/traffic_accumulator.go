package impl

import (
	"strconv"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// Counter slots of an accumulator (cm.TrafficCounters field by field).
const (
	cRequests = iota
	cForwarded
	cStopped
	cBlockedWAF
	cBlockedBehaviour
	cRateLimited
	cRejectedLimit
	cChallenged
	cFailClosed
	cFCTimeout
	cFCBusy
	cFCNotReady
	cFCPanic
	cWouldBlock
	cWouldRateLimit
	cPageViews
	cDetections
	cS1xx
	cS2xx
	cS3xx
	cS4xx
	cS5xx
	cUpstreamErrors
	cUpstreamTimeouts
	cBytesIn
	cBytesOut
	cWaitingPage    // FEAT-03 overlay of cFCBusy, cFCTimeout and cFCBodyBusy
	cRechecked      // FEAT-11, FEAT-13 amendment overlay of cRequests
	cFCBodyBusy     // ADR-0003
	cBlockedCrawler // FEAT-07
	nCounters
)

// Histogram parts.
const (
	hTotal = iota
	hOverhead
	hUpstream
	nHist
)

// dimensionCount counts requests, stopped and would_block of one dimension value.
type dimensionCount [3]int64

// Fixed-size dimensions (exact breakdowns).
type dimensionCounts struct {
	country  [nCountries]dimensionCount
	netClass [11]dimensionCount
	uaClass  [6]dimensionCount
	method   [10]dimensionCount
	status   [5]dimensionCount
	browser  [9]dimensionCount
	os       [8]dimensionCount
	device   [5]dimensionCount
	bot      [13]dimensionCount
}

// trafficAccumulator collects one interval. Top lists (path, asn, referrer, rule) are
// only kept where withTop is set (per-second shard accumulators and the
// 1 min and 10 min aggregates).
type trafficAccumulator struct {
	counters   [nCounters]int64
	histograms [nHist][cm.HistogramBuckets]int64
	dimensions dimensionCounts
	// unique and fresh count visitors (FEAT-04 amendment), bots the bot clients.
	unique clientSketch
	fresh  clientSketch
	bots   clientSketch
	// asnOrg remembers the AS organisation of top ASNs.
	path, asn, referrer, rule *topTable
	withTop                   bool
	// sites are the per-website parts (FEAT-04); siteTopLists keeps their top lists.
	sites            []*siteAccumulator
	siteTop          bool
	siteTopK         int
	siteTopActiveCap int
}

func newTrafficAccumulator(withTop bool, topCap int, slots ...int) *trafficAccumulator {
	n := sites.Slots
	if len(slots) > 0 && slots[0] > 0 {
		n = slots[0]
	}
	a := &trafficAccumulator{withTop: withTop, sites: make([]*siteAccumulator, n), siteTopK: cm.SiteTopK}
	if withTop {
		a.path, a.asn, a.referrer, a.rule = newTopTable(topCap), newTopTable(topCap), newTopTable(topCap), newTopTable(topCap)
	}
	return a
}

func (a *trafficAccumulator) reset() {
	a.counters = [nCounters]int64{}
	a.histograms = [nHist][cm.HistogramBuckets]int64{}
	a.dimensions = dimensionCounts{}
	a.unique.reset()
	a.fresh.reset()
	a.bots.reset()
	if a.withTop {
		a.path.reset()
		a.asn.reset()
		a.referrer.reset()
		a.rule.reset()
	}
	for _, st := range a.sites {
		if st != nil {
			st.reset()
		}
	}
}

func addDimensionCounts(dst, src []dimensionCount) {
	for i := range src {
		dst[i][0] += src[i][0]
		dst[i][1] += src[i][1]
		dst[i][2] += src[i][2]
	}
}

// merge adds o (counters, histograms, dimensions, sketches; top lists when
// both keep them).
func (a *trafficAccumulator) merge(o *trafficAccumulator) {
	for i, v := range o.counters {
		a.counters[i] += v
	}
	for p := range o.histograms {
		for i, v := range o.histograms[p] {
			a.histograms[p][i] += v
		}
	}
	addDimensionCounts(a.dimensions.country[:], o.dimensions.country[:])
	addDimensionCounts(a.dimensions.netClass[:], o.dimensions.netClass[:])
	addDimensionCounts(a.dimensions.uaClass[:], o.dimensions.uaClass[:])
	addDimensionCounts(a.dimensions.method[:], o.dimensions.method[:])
	addDimensionCounts(a.dimensions.status[:], o.dimensions.status[:])
	addDimensionCounts(a.dimensions.browser[:], o.dimensions.browser[:])
	addDimensionCounts(a.dimensions.os[:], o.dimensions.os[:])
	addDimensionCounts(a.dimensions.device[:], o.dimensions.device[:])
	addDimensionCounts(a.dimensions.bot[:], o.dimensions.bot[:])
	a.unique.merge(&o.unique)
	a.fresh.merge(&o.fresh)
	a.bots.merge(&o.bots)
	if a.withTop && o.withTop {
		a.path.merge(o.path)
		a.asn.merge(o.asn)
		a.referrer.merge(o.referrer)
		a.rule.merge(o.rule)
	}
	for i, st := range o.sites {
		if st.used() {
			a.siteSlot(i).merge(st)
		}
	}
}

// traffic returns the counters on the wire.
func (a *trafficAccumulator) traffic() cm.TrafficCounters { return wireCounters(&a.counters) }

func wireCounters(c *[nCounters]int64) cm.TrafficCounters {
	return cm.TrafficCounters{
		Requests: c[cRequests], Forwarded: c[cForwarded], Stopped: c[cStopped], BlockedWAF: c[cBlockedWAF],
		BlockedBehaviour: c[cBlockedBehaviour], RateLimited: c[cRateLimited], RejectedLimit: c[cRejectedLimit], Challenged: c[cChallenged],
		FailClosed:   c[cFailClosed],
		FailClosedBy: cm.FailClosedBy{WAFTimeout: c[cFCTimeout], WAFBusy: c[cFCBusy], NotReady: c[cFCNotReady], Panic: c[cFCPanic], BodyBusy: c[cFCBodyBusy]},
		WouldBlock:   c[cWouldBlock], WouldRateLimit: c[cWouldRateLimit], PageViews: c[cPageViews], Detections: c[cDetections],
		Status:         cm.StatusClasses{S1xx: c[cS1xx], S2xx: c[cS2xx], S3xx: c[cS3xx], S4xx: c[cS4xx], S5xx: c[cS5xx]},
		UpstreamErrors: c[cUpstreamErrors], UpstreamTimeouts: c[cUpstreamTimeouts], BytesIn: c[cBytesIn], BytesOut: c[cBytesOut],
		WaitingPageShown: c[cWaitingPage], Rechecked: c[cRechecked], BlockedCrawler: c[cBlockedCrawler],
	}
}

func wireHistogram(h *[cm.HistogramBuckets]int64) cm.LatencyHistogram {
	out := cm.LatencyHistogram{Scheme: cm.HistogramScheme, Counts: map[string]int64{}}
	for i, v := range h {
		if v > 0 {
			out.Counts[strconv.Itoa(i)] = v
		}
	}
	return out
}

// quantile of one histogram part in ms (nil without data).
func (a *trafficAccumulator) quantile(part int, q float64) *float64 {
	return quantileOf(&a.histograms[part], q)
}

func quantileOf(h *[cm.HistogramBuckets]int64, q float64) *float64 {
	m := map[int]int64{}
	for i, v := range h {
		if v > 0 {
			m[i] = v
		}
	}
	v, ok := cm.Quantile(m, q)
	if !ok {
		return nil
	}
	return &v
}

func dimensionTopList(d []dimensionCount, key func(int) string) []cm.TopEntry {
	var out []cm.TopEntry
	for i, v := range d {
		if v[0] == 0 {
			continue
		}
		out = append(out, cm.TopEntry{Key: key(i), Requests: v[0], Stopped: v[1], WouldBlock: v[2]})
	}
	return out
}

func listKey(l []string) func(int) string { return func(i int) string { return l[i] } }

// bucket builds the wire bucket of a finished interval.
func (a *trafficAccumulator) bucket(start time.Time, res cm.Resolution, step int, partial bool, values cm.MetricValues, objects []cm.ObjectValues) cm.MetricBucket {
	b := cm.MetricBucket{
		T: timestamp(start), Resolution: res, StepS: step, Partial: partial, Traffic: a.traffic(),
		Latency: cm.BucketLatency{Total: wireHistogram(&a.histograms[hTotal]), Overhead: wireHistogram(&a.histograms[hOverhead]), Upstream: wireHistogram(&a.histograms[hUpstream])},
		Sites:   []cm.SiteTraffic{}, Values: values, Objects: objects,
	}
	if a.counters[cRequests] > 0 || !a.unique.empty() || !a.bots.empty() {
		u, n, bt := a.unique.estimate(), a.fresh.estimate(), a.bots.estimate()
		b.Clients = cm.BucketClients{Unique: &u, New: &n, Bots: &bt}
	}
	if a.withTop {
		d := &a.dimensions
		b.Top = &cm.BucketTop{
			Path: a.path.top(cm.TopK, true), ASN: a.asn.top(cm.TopK, false), Referrer: a.referrer.top(cm.TopK, false), Rule: a.rule.top(cm.TopK, false),
			Country: dimensionTopList(d.country[:], countryCode), NetClass: dimensionTopList(d.netClass[:], listKey(reqring.NetClasses)), UAClass: dimensionTopList(d.uaClass[:], listKey(cm.UAClasses)),
			Method: dimensionTopList(d.method[:], listKey(reqring.Methods)), Browser: dimensionTopList(d.browser[:], listKey(cm.BrowserFamilies)), OS: dimensionTopList(d.os[:], listKey(cm.OSFamilies)),
			Device: dimensionTopList(d.device[:], listKey(cm.DeviceClasses)), BotCategory: dimensionTopList(d.bot[:], listKey(cm.BotCategories)),
		}
	}
	return b
}

func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

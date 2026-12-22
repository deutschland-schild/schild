package impl

import (
	"sort"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// v0.5 (FEAT-04): per-website counters, latency histograms, client estimates
// and (10 min ring) top lists. Slot i of an accumulator is the website in
// slot i of the sites view (the first 32 tracked websites; sites.OtherSlot
// sums the rest). A slot is allocated the first time it counts and then
// reset in place, so the request path allocates per slot once per buffer.

// siteAccumulator collects one website in one interval.
type siteAccumulator struct {
	counters   [nCounters]int64
	histograms [nHist][cm.HistogramBuckets]int64
	unique     clientSketch // visitors (FEAT-04 amendment)
	fresh      clientSketch
	bots       clientSketch  // bot clients
	top        *siteTopLists // per-shard and 10 min accumulators only
}

// siteTopLists are the per-website top lists: path, asn, country, referrer and
// rule space-saving (cm.SiteTopK), the small enums exact.
type siteTopLists struct {
	netClass [11]dimensionCount
	uaClass  [6]dimensionCount
	method   [10]dimensionCount
	browser  [9]dimensionCount
	os       [8]dimensionCount
	device   [5]dimensionCount
	bot      [13]dimensionCount

	path, asn, country, referrer, rule *topTable
}

func newSiteTopLists(k int) *siteTopLists {
	if k <= 0 {
		k = cm.SiteTopK
	}
	capK := 2 * k
	return &siteTopLists{path: newTopTable(capK), asn: newTopTable(capK), country: newTopTable(capK), referrer: newTopTable(capK), rule: newTopTable(capK)}
}

func (t *siteTopLists) reset() {
	t.netClass, t.uaClass, t.method = [11]dimensionCount{}, [6]dimensionCount{}, [10]dimensionCount{}
	t.browser, t.os, t.device, t.bot = [9]dimensionCount{}, [8]dimensionCount{}, [5]dimensionCount{}, [13]dimensionCount{}
	t.path.reset()
	t.asn.reset()
	t.country.reset()
	t.referrer.reset()
	t.rule.reset()
}

func (t *siteTopLists) merge(o *siteTopLists) {
	addDimensionCounts(t.netClass[:], o.netClass[:])
	addDimensionCounts(t.uaClass[:], o.uaClass[:])
	addDimensionCounts(t.method[:], o.method[:])
	addDimensionCounts(t.browser[:], o.browser[:])
	addDimensionCounts(t.os[:], o.os[:])
	addDimensionCounts(t.device[:], o.device[:])
	addDimensionCounts(t.bot[:], o.bot[:])
	t.path.merge(o.path)
	t.asn.merge(o.asn)
	t.country.merge(o.country)
	t.referrer.merge(o.referrer)
	t.rule.merge(o.rule)
}

func (t *siteTopLists) wire(k int) *cm.BucketTop {
	if k <= 0 {
		k = cm.SiteTopK
	}
	return &cm.BucketTop{
		Path: t.path.top(k, true), ASN: t.asn.top(k, false), Country: t.country.top(k, false), Referrer: t.referrer.top(k, false), Rule: t.rule.top(k, false),
		NetClass: dimensionTopList(t.netClass[:], listKey(reqring.NetClasses)), UAClass: dimensionTopList(t.uaClass[:], listKey(cm.UAClasses)), Method: dimensionTopList(t.method[:], listKey(reqring.Methods)),
		Browser: dimensionTopList(t.browser[:], listKey(cm.BrowserFamilies)), OS: dimensionTopList(t.os[:], listKey(cm.OSFamilies)), Device: dimensionTopList(t.device[:], listKey(cm.DeviceClasses)),
		BotCategory: dimensionTopList(t.bot[:], listKey(cm.BotCategories)),
	}
}

func (s *siteAccumulator) used() bool { return s != nil && s.counters[cRequests] > 0 }

func (s *siteAccumulator) reset() {
	s.counters = [nCounters]int64{}
	s.histograms = [nHist][cm.HistogramBuckets]int64{}
	s.unique.reset()
	s.fresh.reset()
	s.bots.reset()
	if s.top != nil {
		s.top.reset()
	}
}

func (s *siteAccumulator) merge(o *siteAccumulator) {
	for i, v := range o.counters {
		s.counters[i] += v
	}
	for p := range o.histograms {
		for i, v := range o.histograms[p] {
			s.histograms[p][i] += v
		}
	}
	s.unique.merge(&o.unique)
	s.fresh.merge(&o.fresh)
	s.bots.merge(&o.bots)
	if s.top != nil && o.top != nil {
		s.top.merge(o.top)
	}
}

// siteSlot returns slot i of a, allocating it on first use.
func (a *trafficAccumulator) siteSlot(i int) *siteAccumulator {
	if i < 0 {
		return nil
	}
	if i >= len(a.sites) {
		grown := make([]*siteAccumulator, i+1)
		copy(grown, a.sites)
		a.sites = grown
	}
	s := a.sites[i]
	if s == nil {
		s = &siteAccumulator{}
		if a.siteTop {
			s.top = newSiteTopLists(a.siteTopK)
		}
		a.sites[i] = s
	}
	return s
}

// siteBuckets returns the wire traffic of every slot with requests
// (MetricBucket.sites, FEAT-04); day are the day-long estimates per slot.
func (a *trafficAccumulator) siteBuckets(v *sites.View, day []clientSketch) []cm.SiteTraffic {
	out := []cm.SiteTraffic{}
	if v == nil {
		return out
	}
	// When siteTopActiveCap > 0, only the top N most-active slots in this
	// bucket persist their per-website top lists.
	var allowTop map[int]struct{}
	if a.siteTop && a.siteTopActiveCap > 0 {
		type slotReq struct {
			slot int
			reqs int64
		}
		var active []slotReq
		for i, s := range a.sites {
			if s.used() && s.top != nil && v.SlotName(i) != "" {
				active = append(active, slotReq{slot: i, reqs: s.counters[cRequests]})
			}
		}
		if len(active) > a.siteTopActiveCap {
			sort.Slice(active, func(i, j int) bool {
				if active[i].reqs != active[j].reqs {
					return active[i].reqs > active[j].reqs
				}
				return active[i].slot < active[j].slot
			})
			allowTop = make(map[int]struct{}, a.siteTopActiveCap)
			for _, x := range active[:a.siteTopActiveCap] {
				allowTop[x.slot] = struct{}{}
			}
		}
	}
	for i, s := range a.sites {
		if !s.used() {
			continue
		}
		name := v.SlotName(i)
		if name == "" {
			continue
		}
		st := cm.SiteTraffic{Site: name, Traffic: wireCounters(&s.counters)}
		st.Latency = &cm.BucketLatency{Total: wireHistogram(&s.histograms[hTotal]), Overhead: wireHistogram(&s.histograms[hOverhead]), Upstream: wireHistogram(&s.histograms[hUpstream])}
		u, n, bt := s.unique.estimate(), s.fresh.estimate(), s.bots.estimate()
		st.Clients = &cm.BucketClients{Unique: &u, New: &n, Bots: &bt}
		if i < len(day) {
			d := day[i].estimate()
			st.Clients.UniqueDay = &d
		}
		if a.siteTop && s.top != nil {
			if allowTop == nil {
				st.Top = s.top.wire(a.siteTopK)
			} else if _, ok := allowTop[i]; ok {
				st.Top = s.top.wire(a.siteTopK)
			}
		}
		out = append(out, st)
	}
	return out
}

// countRequest adds one request to a counter set (the gateway's and its
// website's use the same rules).
func countRequest(c *[nCounters]int64, q *monitoring.Request, si int, would, det int64, pageView bool) {
	c[cRequests]++
	switch q.Class {
	case monitoring.Forwarded:
		c[cForwarded]++
	case monitoring.BlockedWAF:
		c[cStopped]++
		c[cBlockedWAF]++
	case monitoring.BlockedBehaviour:
		c[cStopped]++
		c[cBlockedBehaviour]++
	case monitoring.RateLimited:
		c[cStopped]++
		c[cRateLimited]++
	case monitoring.RejectedLimit:
		c[cStopped]++
		c[cRejectedLimit]++
	case monitoring.Challenged:
		c[cStopped]++
		c[cChallenged]++
	case monitoring.BlockedCrawler:
		c[cStopped]++
		c[cBlockedCrawler]++
	case monitoring.FailTimeout:
		c[cFailClosed]++
		c[cFCTimeout]++
		if q.WaitingPage {
			c[cWaitingPage]++
		}
	case monitoring.FailBusy:
		c[cFailClosed]++
		c[cFCBusy]++
		if q.WaitingPage {
			c[cWaitingPage]++
		}
	case monitoring.FailBodyBusy:
		c[cFailClosed]++
		c[cFCBodyBusy]++
		if q.WaitingPage {
			c[cWaitingPage]++
		}
	case monitoring.FailNotReady:
		c[cFailClosed]++
		c[cFCNotReady]++
	case monitoring.FailPanic:
		c[cFailClosed]++
		c[cFCPanic]++
	}
	c[cWouldBlock] += would
	if q.WouldRL && q.Class == monitoring.Forwarded {
		c[cWouldRateLimit]++
	}
	if pageView {
		c[cPageViews]++
	}
	c[cDetections] += det
	c[cS1xx+si]++
	switch q.Upstream {
	case monitoring.UpstreamError:
		c[cUpstreamErrors]++
	case monitoring.UpstreamTimeout:
		c[cUpstreamTimeouts]++
	}
	c[cBytesIn] += q.BytesIn
	c[cBytesOut] += q.BytesOut
	if q.Rechecked {
		c[cRechecked]++
	}
}

// histRequest adds the latency of one request.
func histRequest(h *[nHist][cm.HistogramBuckets]int64, q *monitoring.Request) {
	if !q.Timed {
		return
	}
	total := q.Total
	h[hTotal][cm.BucketOf(milliseconds(total))]++
	if q.Class == monitoring.Forwarded {
		h[hUpstream][cm.BucketOf(milliseconds(q.UpstreamDur))]++
		total -= q.UpstreamDur
	}
	h[hOverhead][cm.BucketOf(milliseconds(total))]++
}

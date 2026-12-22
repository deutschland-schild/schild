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

// siteAcc collects one website in one interval.
type siteAcc struct {
	c      [nCounters]int64
	hist   [nHist][cm.HistogramBuckets]int64
	unique hll // visitors (FEAT-04 amendment)
	fresh  hll
	bots   hll      // bot clients
	top    *siteTop // per-shard and 10 min accumulators only
}

// siteTop are the per-website top lists: path, asn, country, referrer and
// rule space-saving (cm.SiteTopK), the small enums exact.
type siteTop struct {
	netClass [11]dimCount
	uaClass  [6]dimCount
	method   [10]dimCount
	browser  [9]dimCount
	os       [8]dimCount
	device   [5]dimCount
	bot      [13]dimCount

	path, asn, country, ref, rule *topTable
}

func newSiteTop(k int) *siteTop {
	if k <= 0 {
		k = cm.SiteTopK
	}
	capK := 2 * k
	return &siteTop{path: newTopTable(capK), asn: newTopTable(capK), country: newTopTable(capK), ref: newTopTable(capK), rule: newTopTable(capK)}
}

func (t *siteTop) reset() {
	t.netClass, t.uaClass, t.method = [11]dimCount{}, [6]dimCount{}, [10]dimCount{}
	t.browser, t.os, t.device, t.bot = [9]dimCount{}, [8]dimCount{}, [5]dimCount{}, [13]dimCount{}
	t.path.reset()
	t.asn.reset()
	t.country.reset()
	t.ref.reset()
	t.rule.reset()
}

func (t *siteTop) merge(o *siteTop) {
	addDims(t.netClass[:], o.netClass[:])
	addDims(t.uaClass[:], o.uaClass[:])
	addDims(t.method[:], o.method[:])
	addDims(t.browser[:], o.browser[:])
	addDims(t.os[:], o.os[:])
	addDims(t.device[:], o.device[:])
	addDims(t.bot[:], o.bot[:])
	t.path.merge(o.path)
	t.asn.merge(o.asn)
	t.country.merge(o.country)
	t.ref.merge(o.ref)
	t.rule.merge(o.rule)
}

func (t *siteTop) wire(k int) *cm.BucketTop {
	if k <= 0 {
		k = cm.SiteTopK
	}
	return &cm.BucketTop{
		Path: t.path.top(k, true), ASN: t.asn.top(k, false), Country: t.country.top(k, false), Referrer: t.ref.top(k, false), Rule: t.rule.top(k, false),
		NetClass: dimTop(t.netClass[:], listKey(reqring.NetClasses)), UAClass: dimTop(t.uaClass[:], listKey(cm.UAClasses)), Method: dimTop(t.method[:], listKey(reqring.Methods)),
		Browser: dimTop(t.browser[:], listKey(cm.BrowserFamilies)), OS: dimTop(t.os[:], listKey(cm.OSFamilies)), Device: dimTop(t.device[:], listKey(cm.DeviceClasses)),
		BotCategory: dimTop(t.bot[:], listKey(cm.BotCategories)),
	}
}

func (s *siteAcc) used() bool { return s != nil && s.c[cRequests] > 0 }

func (s *siteAcc) reset() {
	s.c = [nCounters]int64{}
	s.hist = [nHist][cm.HistogramBuckets]int64{}
	s.unique.reset()
	s.fresh.reset()
	s.bots.reset()
	if s.top != nil {
		s.top.reset()
	}
}

func (s *siteAcc) merge(o *siteAcc) {
	for i, v := range o.c {
		s.c[i] += v
	}
	for p := range o.hist {
		for i, v := range o.hist[p] {
			s.hist[p][i] += v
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
func (a *accum) siteSlot(i int) *siteAcc {
	if i < 0 {
		return nil
	}
	if i >= len(a.sites) {
		grown := make([]*siteAcc, i+1)
		copy(grown, a.sites)
		a.sites = grown
	}
	s := a.sites[i]
	if s == nil {
		s = &siteAcc{}
		if a.siteTop {
			s.top = newSiteTop(a.siteTopK)
		}
		a.sites[i] = s
	}
	return s
}

// siteBuckets returns the wire traffic of every slot with requests
// (MetricBucket.sites, FEAT-04); day are the day-long estimates per slot.
func (a *accum) siteBuckets(v *sites.View, day []hll) []cm.SiteTraffic {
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
				active = append(active, slotReq{slot: i, reqs: s.c[cRequests]})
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
		st := cm.SiteTraffic{Site: name, Traffic: trafficOf(&s.c)}
		st.Latency = &cm.BucketLatency{Total: histOf(&s.hist[hTotal]), Overhead: histOf(&s.hist[hOverhead]), Upstream: histOf(&s.hist[hUpstream])}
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
	h[hTotal][cm.BucketOf(ms(total))]++
	if q.Class == monitoring.Forwarded {
		h[hUpstream][cm.BucketOf(ms(q.UpstreamDur))]++
		total -= q.UpstreamDur
	}
	h[hOverhead][cm.BucketOf(ms(total))]++
}

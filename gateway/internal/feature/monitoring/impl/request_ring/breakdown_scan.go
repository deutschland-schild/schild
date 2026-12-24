package request_ring

import (
	"context"
	"math"
	"math/bits"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// scanMatched calls fn for every record of the range whose site and filter
// set see it; the caller holds the query lock. It is the shared opening of
// the scans that count records rather than derive keys.
func (r *RequestRing) scanMatched(ctx context.Context, site string, from, to int64, fs []reqring.DimensionFilter, fn func(x *ringRecord, w float64)) (scanInfo, error) {
	k := newDimensionKeys()
	return r.scanRecords(ctx, from, to, func(x *ringRecord, w float64) {
		if site != "" && x.Site != site || !k.match(fs, x) {
			return
		}
		fn(x, w)
	})
}

// visitorSketch is a small HyperLogLog (p = 12) over visitor keys, which are already
// uniformly random.
type visitorSketch [1 << 12]uint8

func (h *visitorSketch) add(v [8]byte) {
	x := uint64(v[0])<<56 | uint64(v[1])<<48 | uint64(v[2])<<40 | uint64(v[3])<<32 | uint64(v[4])<<24 | uint64(v[5])<<16 | uint64(v[6])<<8 | uint64(v[7])
	i := x >> 52
	rho := uint8(bits.LeadingZeros64(x<<12|1<<11)) + 1
	if rho > h[i] {
		h[i] = rho
	}
}

func (h *visitorSketch) estimate() float64 {
	m := float64(len(h))
	sum, zeros := 0.0, 0
	for _, r := range h {
		sum += math.Ldexp(1, -int(r))
		if r == 0 {
			zeros++
		}
	}
	e := 0.7213 / (1 + 1.079/m) * m * m / sum
	if e <= 2.5*m && zeros > 0 {
		e = m * math.Log(m/float64(zeros))
	}
	return e
}

// Kpis answers the KPI row of a website from the ring (filters the
// monitoring rings cannot combine). Visitors: distinct visitor keys of
// browser requests schild forwarded, per UTC day, summed (FEAT-04; always a
// Näherungswert).
func (r *RequestRing) Kpis(ctx context.Context, site string, from, to time.Time, fs []reqring.DimensionFilter) (websites.KpiSet, error) {
	if err := r.lockForQuery(ctx); err != nil {
		return websites.KpiSet{}, err
	}
	defer r.unlockAfterQuery()
	var counts [5]float64 // requests, stopped, would_block, page views, 5xx
	var hist [cm.HistogramBuckets]float64
	days := map[int64]*visitorSketch{}
	// Consistent sampling: count only visitors every segment of the range
	// keeps (those below the highest level), then scale by 2^level.
	var lv uint8
	for _, f := range r.snapshot(kindSampled, from.UnixMilli(), to.UnixMilli()) {
		lv = max(lv, f.level)
	}
	info, err := r.scanMatched(ctx, site, from.UnixMilli(), to.UnixMilli(), fs, func(x *ringRecord, w float64) {
		counts[0] += w
		if isStopped(x.Outcome) {
			counts[1] += w
		}
		if x.Outcome == reqring.OutcomeWouldBlock {
			counts[2] += w
		}
		if x.PageView {
			counts[3] += w
		}
		if x.Status >= 500 {
			counts[4] += w
		}
		hist[min(int(x.Dur), cm.HistogramBuckets-1)] += w
		if x.isForwardedBrowser() && inSample(x.Visitor, lv) {
			d := x.T / 86_400_000
			h := days[d]
			if h == nil {
				h = new(visitorSketch)
				days[d] = h
			}
			h.add(x.Visitor)
		}
	})
	if err != nil {
		return websites.KpiSet{}, err
	}
	return kpiSet(from, info, lv, counts, &hist, days), nil
}

// kpiSet assembles the KPI row from the scan totals, the latency histogram
// and the per-day visitor sketches; counts[4] (5xx) is the error rate.
func kpiSet(from time.Time, info scanInfo, lv uint8, counts [5]float64, hist *[cm.HistogramBuckets]float64, days map[int64]*visitorSketch) websites.KpiSet {
	partial := from.UnixMilli() < info.covered || info.covered == 0
	exact := info.exact()
	val := func(v float64, ex bool) websites.KpiValue {
		v = math.Round(v)
		return websites.KpiValue{Value: &v, Exact: ex, Partial: partial}
	}
	req, stop, would, pv, s5 := counts[0], counts[1], counts[2], counts[3], counts[4]
	out := websites.KpiSet{Requests: val(req, exact), Stopped: val(stop, exact), WouldBlock: val(would, exact), PageViews: val(pv, exact)}
	if req > 0 {
		e := s5 / req
		out.ErrorRate = websites.KpiValue{Value: &e, Exact: exact, Partial: partial}
	} else {
		out.ErrorRate = websites.KpiValue{Unavailable: "no_data"}
	}
	if p, ok := reqring.LatencyQuantile(hist, 0.95); ok {
		out.LatencyP95MS = websites.KpiValue{Value: &p, Exact: false, Partial: partial, ErrorBound: 0.25}
	} else {
		out.LatencyP95MS = websites.KpiValue{Unavailable: "no_data"}
	}
	var vis float64
	for _, h := range days {
		vis += h.estimate()
	}
	vis *= float64(uint64(1) << lv)
	out.Visitors = val(vis, false)
	return out
}

// RingBreakdown is a breakdown from the ring.
type RingBreakdown struct {
	Items   []cm.TopEntry
	Total   [3]int64 // requests, stopped, would_block
	Other   [3]int64
	Exact   bool
	Partial bool
}

// aiLabels of the AI assistant referrer keys.
var aiLabels = func() map[string]string {
	m := map[string]string{}
	for _, a := range cm.AIAssistants {
		m[cm.ReferrerAI+a.ID] = a.Name
	}
	return m
}()

// breakdownDimensions are the dimensions one breakdown scan fills.
var breakdownDimensions = []string{"path", "country", "asn", "net_class", "ua_class", "method", "status_class", "site", "referrer", "browser", "os", "device", "bot_category", "rule"}

type breakdownCounts struct{ req, stop, would, det float64 }

func (a *breakdownCounts) add(x *ringRecord, w float64) {
	a.req += w
	if isStopped(x.Outcome) {
		a.stop += w
	}
	if x.Outcome == reqring.OutcomeWouldBlock {
		a.would += w
	}
	if x.isWAFAlert() {
		a.det += w
	}
}

// maxBreakdownKeys bounds the entries of one dimension per scan; the rest is
// "other".
const maxBreakdownKeys = 1 << 14

// maxUserAgentKey bounds a user_agent key (TopEntry.key, FilterExpr value): a cut
// key is a part of the User-Agent, so its filter still matches (FEAT-11).
const maxUserAgentKey = 512

// cachedBreakdown is one cached breakdown scan: every dimension under one filter
// set, so the panels of a filtered website view cost one scan.
type cachedBreakdown struct {
	key  string
	at   time.Time
	dims map[string]map[string]*breakdownCounts
	ips  map[netip.Addr]*breakdownCounts // by=ip (FEAT-11), keyed by address to spare a string per record
	tot  [2]breakdownCounts              // all, rule (detections)
	info scanInfo
	from int64
}

// breakdownCacheTTL: a cached breakdown scan answers for this long.
const breakdownCacheTTL = 30 * time.Second

func breakdownCacheKey(site string, from, to time.Time, fs []reqring.DimensionFilter) string {
	var b strings.Builder
	b.WriteString(site)
	b.WriteByte(0)
	b.WriteString(strconv.FormatInt(from.UnixMilli(), 10))
	b.WriteByte(0)
	b.WriteString(strconv.FormatInt(to.UnixMilli(), 10))
	for _, f := range fs {
		b.WriteByte(0)
		b.WriteString(f.Dim)
		b.WriteByte(':')
		b.WriteString(f.Value)
	}
	return b.String()
}

// Breakdown answers getTrafficBreakdown under filters from the ring.
func (r *RequestRing) Breakdown(ctx context.Context, by, site string, from, to time.Time, fs []reqring.DimensionFilter, top int) (RingBreakdown, error) {
	if top <= 0 {
		top = 20
	}
	e, err := r.breakdownScan(ctx, site, from, to, fs)
	if err != nil {
		return RingBreakdown{}, err
	}
	m := e.dims[by]
	if by == "ip" {
		m = make(map[string]*breakdownCounts, len(e.ips))
		for a, acc := range e.ips {
			m[a.String()] = acc
		}
	}
	tot := e.tot[0]
	if by == "rule" {
		tot = e.tot[1]
	}
	out := RingBreakdown{Exact: e.info.exact(), Partial: e.from < e.info.covered || e.info.covered == 0, Items: []cm.TopEntry{}}
	for key, a := range m {
		it := cm.TopEntry{Key: key, Requests: int64(math.Round(a.req)), Stopped: int64(math.Round(a.stop)), WouldBlock: int64(math.Round(a.would))}
		if by == "rule" {
			it.Requests = int64(math.Round(a.det))
		}
		if by == "path" {
			it.Detections = int64(math.Round(a.det))
		}
		if by == "referrer" {
			it.Label = aiLabels[key]
		}
		out.Items = append(out.Items, it)
	}
	sort.Slice(out.Items, func(i, j int) bool {
		if out.Items[i].Requests != out.Items[j].Requests {
			return out.Items[i].Requests > out.Items[j].Requests
		}
		return out.Items[i].Key < out.Items[j].Key
	})
	out.Total = [3]int64{int64(math.Round(tot.req)), int64(math.Round(tot.stop)), int64(math.Round(tot.would))}
	if len(out.Items) > top {
		out.Items = out.Items[:top]
	}
	out.Other = out.Total
	for _, it := range out.Items {
		out.Other[0] -= it.Requests
		out.Other[1] -= it.Stopped
		out.Other[2] -= it.WouldBlock
	}
	for i := range out.Other {
		out.Other[i] = max(0, out.Other[i])
	}
	return out, nil
}

func (r *RequestRing) breakdownScan(ctx context.Context, site string, from, to time.Time, fs []reqring.DimensionFilter) (*cachedBreakdown, error) {
	key := breakdownCacheKey(site, from, to, fs)
	now := time.Now()
	if e := r.breakdownFromCache(key, now); e != nil {
		return e, nil
	}
	if err := r.lockForQuery(ctx); err != nil {
		return nil, err
	}
	defer r.unlockAfterQuery()
	// Another panel may have filled the cache while this one waited.
	if e := r.breakdownFromCache(key, now); e != nil {
		return e, nil
	}
	k := newDimensionKeys()
	e := &cachedBreakdown{key: key, at: now, dims: map[string]map[string]*breakdownCounts{}, ips: map[netip.Addr]*breakdownCounts{}, from: from.UnixMilli()}
	for _, d := range breakdownDimensions {
		e.dims[d] = map[string]*breakdownCounts{}
	}
	e.dims["user_agent"] = map[string]*breakdownCounts{}
	info, err := r.scanRecords(ctx, from.UnixMilli(), to.UnixMilli(), func(x *ringRecord, w float64) {
		if site != "" && x.Site != site || !k.match(fs, x) {
			return
		}
		e.addRecord(k, x, w)
	})
	if err != nil {
		return nil, err
	}
	e.info = info
	r.storeBreakdown(e)
	return e, nil
}

// breakdownFromCache returns the scan of key when a cached one is still fresh
// at now. The caller holds the query lock or waits for it.
func (r *RequestRing) breakdownFromCache(key string, now time.Time) *cachedBreakdown {
	r.breakdownCacheLock.Lock()
	defer r.breakdownCacheLock.Unlock()
	for _, e := range r.breakdownCache {
		if e.key == key && now.Sub(e.at) < breakdownCacheTTL {
			return e
		}
	}
	return nil
}

// storeBreakdown appends a scan to the cache, keeping the four newest
// entries (the panels of one website view).
func (r *RequestRing) storeBreakdown(e *cachedBreakdown) {
	r.breakdownCacheLock.Lock()
	r.breakdownCache = append(r.breakdownCache, e)
	if len(r.breakdownCache) > 4 {
		r.breakdownCache = r.breakdownCache[len(r.breakdownCache)-4:]
	}
	r.breakdownCacheLock.Unlock()
}

// addRecord counts one record of a breakdown scan in its dimension entries.
func (e *cachedBreakdown) addRecord(k *dimensionKeys, x *ringRecord, w float64) {
	t := &e.tot[0]
	t.req += w
	if isStopped(x.Outcome) {
		t.stop += w
	}
	if x.Outcome == reqring.OutcomeWouldBlock {
		t.would += w
	}
	for _, d := range breakdownDimensions[:len(breakdownDimensions)-1] {
		if key := k.key(d, x); key != "" {
			addBreakdownKey(e.dims[d], key, x, w)
		}
	}
	e.addIP(x, w)
	if x.UA != "" {
		addBreakdownKey(e.dims["user_agent"], userAgentKey(x.UA), x, w)
	}
	if x.isWAFAlert() {
		e.addAlert(x, w)
	}
}

// addIP counts a record in the by=ip dimension, bounded like the string
// dimensions.
func (e *cachedBreakdown) addIP(x *ringRecord, w float64) {
	if !x.IP.IsValid() {
		return
	}
	a := e.ips[x.IP]
	if a == nil && len(e.ips) < maxBreakdownKeys {
		a = &breakdownCounts{}
		e.ips[x.IP] = a
	}
	if a != nil {
		a.add(x, w)
	}
}

// addAlert counts an alerting record in the rule total and its rule entries.
func (e *cachedBreakdown) addAlert(x *ringRecord, w float64) {
	rt := &e.tot[1]
	rt.req += w
	if x.Outcome == reqring.OutcomeBlockedWAF {
		rt.stop += w
	} else {
		rt.would += w
	}
	for i := uint8(0); i < x.NRules; i++ {
		addBreakdownKey(e.dims["rule"], x.Rules[i], x, w)
	}
}

// addBreakdownKey adds a record to the entry of key in a dimension map, bounded by
// maxBreakdownKeys; the rest is "other".
func addBreakdownKey(m map[string]*breakdownCounts, key string, x *ringRecord, w float64) {
	a := m[key]
	if a == nil {
		if len(m) >= maxBreakdownKeys {
			return // bounded; the rest is "other"
		}
		a = &breakdownCounts{}
		m[key] = a
	}
	a.add(x, w)
}

// RingSeriesPoint counts of one step.
type RingSeriesPoint struct {
	Requests, Stopped, WouldBlock, Detections, PageViews float64
	N                                                    int
}

// Series answers request counters per step under filters: points[i] covers
// [first + i*step, first + (i+1)*step).
func (r *RequestRing) Series(ctx context.Context, site string, first time.Time, step time.Duration, n int, fs []reqring.DimensionFilter) ([]RingSeriesPoint, bool, error) {
	if err := r.lockForQuery(ctx); err != nil {
		return nil, false, err
	}
	defer r.unlockAfterQuery()
	pts := make([]RingSeriesPoint, n)
	f0, st := first.UnixMilli(), step.Milliseconds()
	info, err := r.scanMatched(ctx, site, f0, f0+int64(n)*st, fs, func(x *ringRecord, w float64) {
		i := int((x.T - f0) / st)
		if i < 0 || i >= n {
			return
		}
		p := &pts[i]
		p.N++
		p.Requests += w
		if isStopped(x.Outcome) {
			p.Stopped += w
		}
		if x.Outcome == reqring.OutcomeWouldBlock {
			p.WouldBlock += w
		}
		if x.isWAFAlert() {
			p.Detections += w
		}
		if x.PageView {
			p.PageViews += w
		}
	})
	return pts, info.exact(), err
}

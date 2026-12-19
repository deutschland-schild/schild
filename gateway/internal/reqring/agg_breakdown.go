package reqring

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
)

// ---------------------------------------------------------------- KPIs

// scanMatched calls fn for every record of the range whose site and filter
// set see it; the caller holds the query lock. It is the shared opening of
// the scans that count records rather than derive keys.
func (r *Ring) scanMatched(ctx context.Context, site string, from, to int64, fs []DimFilter, fn func(x *Rec, w float64)) (scanInfo, error) {
	k := newKeyer()
	return r.aggScan(ctx, from, to, func(x *Rec, w float64) {
		if site != "" && x.Site != site || !k.match(fs, x) {
			return
		}
		fn(x, w)
	})
}

// hll is a small HyperLogLog (p = 12) over visitor keys, which are already
// uniformly random.
type hll [1 << 12]uint8

func (h *hll) add(v [8]byte) {
	x := uint64(v[0])<<56 | uint64(v[1])<<48 | uint64(v[2])<<40 | uint64(v[3])<<32 | uint64(v[4])<<24 | uint64(v[5])<<16 | uint64(v[6])<<8 | uint64(v[7])
	i := x >> 52
	rho := uint8(bits.LeadingZeros64(x<<12|1<<11)) + 1
	if rho > h[i] {
		h[i] = rho
	}
}

func (h *hll) estimate() float64 {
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
func (r *Ring) Kpis(ctx context.Context, site string, from, to time.Time, fs []DimFilter) (websites.KpiSet, error) {
	if err := r.wait(ctx); err != nil {
		return websites.KpiSet{}, err
	}
	defer r.unlock()
	var counts [5]float64 // requests, stopped, would_block, page views, 5xx
	var hist [cm.HistogramBuckets]float64
	days := map[int64]*hll{}
	// Consistent sampling: count only visitors every segment of the range
	// keeps (those below the highest level), then scale by 2^level.
	var lv uint8
	for _, f := range r.snapshot(kindSeg, from.UnixMilli(), to.UnixMilli()) {
		lv = max(lv, f.level)
	}
	info, err := r.scanMatched(ctx, site, from.UnixMilli(), to.UnixMilli(), fs, func(x *Rec, w float64) {
		counts[0] += w
		if stopped(x.Outcome) {
			counts[1] += w
		}
		if x.Outcome == OutWouldBlock {
			counts[2] += w
		}
		if x.PageView {
			counts[3] += w
		}
		if x.Status >= 500 {
			counts[4] += w
		}
		hist[min(int(x.Dur), cm.HistogramBuckets-1)] += w
		if browserFwd(x) && keep(x.Visitor, lv) {
			d := x.T / 86_400_000
			h := days[d]
			if h == nil {
				h = new(hll)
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
func kpiSet(from time.Time, info scanInfo, lv uint8, counts [5]float64, hist *[cm.HistogramBuckets]float64, days map[int64]*hll) websites.KpiSet {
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
	if p, ok := quantile(hist, 0.95); ok {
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

func quantile(h *[cm.HistogramBuckets]float64, q float64) (float64, bool) {
	var total float64
	for _, n := range h {
		total += n
	}
	if total == 0 {
		return 0, false
	}
	target := math.Ceil(q * total)
	var cum float64
	for i, n := range h {
		cum += n
		if cum >= target {
			return durMS(uint8(i)), true
		}
	}
	return durMS(cm.HistogramBuckets - 2), true
}

// ---------------------------------------------------------------- breakdown

// Breakdown is a breakdown from the ring.
type Breakdown struct {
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

// bdDims are the dimensions one breakdown scan fills.
var bdDims = []string{"path", "country", "asn", "net_class", "ua_class", "method", "status_class", "site", "referrer", "browser", "os", "device", "bot_category", "rule"}

type bdAcc struct{ req, stop, would, det float64 }

func (a *bdAcc) add(x *Rec, w float64) {
	a.req += w
	if stopped(x.Outcome) {
		a.stop += w
	}
	if x.Outcome == OutWouldBlock {
		a.would += w
	}
	if alert(x) {
		a.det += w
	}
}

// maxBdKeys bounds the entries of one dimension per scan; the rest is
// "other".
const maxBdKeys = 1 << 14

// maxUAKey bounds a user_agent key (TopEntry.key, FilterExpr value): a cut
// key is a part of the User-Agent, so its filter still matches (FEAT-11).
const maxUAKey = 512

// bdEntry is one cached breakdown scan: every dimension under one filter
// set, so the panels of a filtered website view cost one scan.
type bdEntry struct {
	key  string
	at   time.Time
	dims map[string]map[string]*bdAcc
	ips  map[netip.Addr]*bdAcc // by=ip (FEAT-11), keyed by address to spare a string per record
	tot  [2]bdAcc              // all, rule (detections)
	info scanInfo
	from int64
}

// bdTTL: a cached breakdown scan answers for this long.
const bdTTL = 30 * time.Second

func bdKey(site string, from, to time.Time, fs []DimFilter) string {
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
func (r *Ring) Breakdown(ctx context.Context, by, site string, from, to time.Time, fs []DimFilter, top int) (Breakdown, error) {
	if top <= 0 {
		top = 20
	}
	e, err := r.breakdownScan(ctx, site, from, to, fs)
	if err != nil {
		return Breakdown{}, err
	}
	m := e.dims[by]
	if by == "ip" {
		m = make(map[string]*bdAcc, len(e.ips))
		for a, acc := range e.ips {
			m[a.String()] = acc
		}
	}
	tot := e.tot[0]
	if by == "rule" {
		tot = e.tot[1]
	}
	out := Breakdown{Exact: e.info.exact(), Partial: e.from < e.info.covered || e.info.covered == 0, Items: []cm.TopEntry{}}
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

func (r *Ring) breakdownScan(ctx context.Context, site string, from, to time.Time, fs []DimFilter) (*bdEntry, error) {
	key := bdKey(site, from, to, fs)
	now := time.Now()
	if e := r.cachedBreakdown(key, now); e != nil {
		return e, nil
	}
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	defer r.unlock()
	// Another panel may have filled the cache while this one waited.
	if e := r.cachedBreakdown(key, now); e != nil {
		return e, nil
	}
	k := newKeyer()
	e := &bdEntry{key: key, at: now, dims: map[string]map[string]*bdAcc{}, ips: map[netip.Addr]*bdAcc{}, from: from.UnixMilli()}
	for _, d := range bdDims {
		e.dims[d] = map[string]*bdAcc{}
	}
	e.dims["user_agent"] = map[string]*bdAcc{}
	info, err := r.aggScan(ctx, from.UnixMilli(), to.UnixMilli(), func(x *Rec, w float64) {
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

// cachedBreakdown returns the scan of key when a cached one is still fresh
// at now. The caller holds the query lock or waits for it.
func (r *Ring) cachedBreakdown(key string, now time.Time) *bdEntry {
	r.bdMu.Lock()
	defer r.bdMu.Unlock()
	for _, e := range r.bdCache {
		if e.key == key && now.Sub(e.at) < bdTTL {
			return e
		}
	}
	return nil
}

// storeBreakdown appends a scan to the cache, keeping the four newest
// entries (the panels of one website view).
func (r *Ring) storeBreakdown(e *bdEntry) {
	r.bdMu.Lock()
	r.bdCache = append(r.bdCache, e)
	if len(r.bdCache) > 4 {
		r.bdCache = r.bdCache[len(r.bdCache)-4:]
	}
	r.bdMu.Unlock()
}

// addRecord counts one record of a breakdown scan in its dimension entries.
func (e *bdEntry) addRecord(k *keyer, x *Rec, w float64) {
	t := &e.tot[0]
	t.req += w
	if stopped(x.Outcome) {
		t.stop += w
	}
	if x.Outcome == OutWouldBlock {
		t.would += w
	}
	for _, d := range bdDims[:len(bdDims)-1] {
		if key := k.key(d, x); key != "" {
			addBdKey(e.dims[d], key, x, w)
		}
	}
	e.addIP(x, w)
	if x.UA != "" {
		addBdKey(e.dims["user_agent"], uaKey(x.UA), x, w)
	}
	if alert(x) {
		e.addAlert(x, w)
	}
}

// addIP counts a record in the by=ip dimension, bounded like the string
// dimensions.
func (e *bdEntry) addIP(x *Rec, w float64) {
	if !x.IP.IsValid() {
		return
	}
	a := e.ips[x.IP]
	if a == nil && len(e.ips) < maxBdKeys {
		a = &bdAcc{}
		e.ips[x.IP] = a
	}
	if a != nil {
		a.add(x, w)
	}
}

// addAlert counts an alerting record in the rule total and its rule entries.
func (e *bdEntry) addAlert(x *Rec, w float64) {
	rt := &e.tot[1]
	rt.req += w
	if x.Outcome == OutBlockedWAF {
		rt.stop += w
	} else {
		rt.would += w
	}
	for i := uint8(0); i < x.NRules; i++ {
		addBdKey(e.dims["rule"], x.Rules[i], x, w)
	}
}

// addBdKey adds a record to the entry of key in a dimension map, bounded by
// maxBdKeys; the rest is "other".
func addBdKey(m map[string]*bdAcc, key string, x *Rec, w float64) {
	a := m[key]
	if a == nil {
		if len(m) >= maxBdKeys {
			return // bounded; the rest is "other"
		}
		a = &bdAcc{}
		m[key] = a
	}
	a.add(x, w)
}

// ---------------------------------------------------------------- series

// SeriesPoint counts of one step.
type SeriesPoint struct {
	Requests, Stopped, WouldBlock, Detections, PageViews float64
	N                                                    int
}

// Series answers request counters per step under filters: points[i] covers
// [first + i*step, first + (i+1)*step).
func (r *Ring) Series(ctx context.Context, site string, first time.Time, step time.Duration, n int, fs []DimFilter) ([]SeriesPoint, bool, error) {
	if err := r.wait(ctx); err != nil {
		return nil, false, err
	}
	defer r.unlock()
	pts := make([]SeriesPoint, n)
	f0, st := first.UnixMilli(), step.Milliseconds()
	info, err := r.scanMatched(ctx, site, f0, f0+int64(n)*st, fs, func(x *Rec, w float64) {
		i := int((x.T - f0) / st)
		if i < 0 || i >= n {
			return
		}
		p := &pts[i]
		p.N++
		p.Requests += w
		if stopped(x.Outcome) {
			p.Stopped += w
		}
		if x.Outcome == OutWouldBlock {
			p.WouldBlock += w
		}
		if alert(x) {
			p.Detections += w
		}
		if x.PageView {
			p.PageViews += w
		}
	})
	return pts, info.exact(), err
}

package impl

import (
	"errors"
	"sort"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// maxSeries bounds the series of one answer (SeriesResult.series maxItems).
const maxSeries = 128

// seriesReadPlan is the resolved ring range of a Series query.
type seriesReadPlan struct {
	ring  cm.Ring
	from  time.Time
	end   time.Time
	first time.Time
	step  time.Duration
	n     int
	merge int
}

// seriesPoint merges the buckets of one point: counters and histograms
// summed, gauges avg of averages, min of minima, max of maxima, estimates
// the mean of the bucket values.
type seriesPoint struct {
	n       int
	first   *cm.MetricBucket
	traffic cm.TrafficCounters
	hist    [nHist]map[string]int64
	uniq    mergedEstimate
	fresh   mergedEstimate
	day     mergedEstimate
	bots    mergedEstimate
	values  mergedValues
	objects map[string]*mergedValues
	order   []string
	kinds   map[string]string
	partial bool
	span    float64
}

type mergedEstimate struct {
	sum int64
	n   int64
}

type gaugeMerge struct {
	sumAvg, min, max float64
	n                int
}

type mergedValues struct {
	gauges   map[string]*gaugeMerge
	counters map[string]float64
}

func newSeriesReadPlan(plan cm.SeriesPlan, now time.Time) seriesReadPlan {
	pl := seriesReadPlan{
		ring:  plan.Ring,
		first: plan.First,
		step:  plan.Step,
		n:     plan.Points,
		merge: plan.Merge,
	}
	pl.end = pl.first.Add(time.Duration(pl.n) * pl.step) // end of the last point
	pl.from = pl.first
	if o := pl.ring.Oldest(now); pl.from.Before(o) {
		pl.from = o
	}
	return pl
}

// Series answers queryMetricSeries. v0.5 (FEAT-04): resolution auto over the
// coarsest ring merges buckets per point (cm.Plan, buckets_per_point), a
// rate divides by the seconds a point really covers, partial marks
// incomplete points, site selects one website and one filter is answered
// from the top lists (the per-website lists of the 10 min ring).
func (m nodeView) Series(q monitoring.SeriesQuery, now time.Time) (cm.SeriesResult, error) {
	sel, filters, qs, err := m.parseSeriesQuery(q)
	if err != nil {
		return cm.SeriesResult{}, err
	}
	if seriesNeedsRing(filters, qs) {
		// FEAT-11: the request ring answers within its window.
		return m.seriesRing(q, sel, filters, qs, now)
	}
	rings := m.rings
	if len(filters) == 1 {
		// Top lists: gateway-wide in the 1 min and 10 min rings, per
		// website in the 10 min ring only.
		rings = m.rings[1:]
		if !sel.whole {
			rings = m.rings[2:]
		}
		if !seriesResolutionAllowed(q.Resolution, rings) {
			return cm.SeriesResult{}, monitoring.ErrFilterUnavailable
		}
	}
	plan, err := cm.Plan(rings, q.Resolution, q.From, q.To, now)
	if errors.Is(err, cm.ErrTooManyPoints) {
		return cm.SeriesResult{}, err
	}
	if err != nil {
		return cm.SeriesResult{}, &monitoring.ErrInvalid{Param: "from", Msg: err.Error()}
	}
	pl := newSeriesReadPlan(plan, now)
	parts := sel.seriesParts(filters)
	starts := m.store.startTimes(pl.first, pl.end)
	points, err := m.aggregateSeries(pl, sel, filters, parts, starts, now)
	if err != nil {
		return cm.SeriesResult{}, err
	}
	res := cm.SeriesResult{From: timestamp(pl.first), To: timestamp(pl.end), Resolution: pl.ring.Resolution, StepS: int(pl.step.Seconds()), Points: pl.n,
		Site: q.Site, Series: []cm.MetricSeries{}, Restarts: []string{}}
	if pl.merge > 1 {
		res.BucketsPerPoint = pl.merge
	}
	for _, t := range starts {
		res.Restarts = append(res.Restarts, timestamp(t))
	}
	if len(filters) == 1 {
		res.Filters, res.Source = q.Filters, "rings"
	}
	res.Partial = seriesPartial(points, pl.first, pl.step, pl.ring.Start(now))
	buckets, spans := seriesBuckets(points)
	res.Series = m.seriesList(q, qs, filters, sel, buckets, spans)
	return res, nil
}

func (m nodeView) parseSeriesQuery(q monitoring.SeriesQuery) (siteSelection, []monitoring.Filter, []cm.Query, error) {
	sel, err := m.selectSite(q.Site)
	if err != nil {
		return siteSelection{}, nil, nil, &monitoring.ErrInvalid{Param: "site", Msg: "unknown site"}
	}
	filters, err := monitoring.ParseFilters(q.Filters)
	if err != nil {
		return siteSelection{}, nil, nil, err
	}
	if len(q.Metrics) == 0 || len(q.Metrics) > cm.MaxSeries {
		return siteSelection{}, nil, nil, &monitoring.ErrInvalid{Param: "metric", Msg: "1 to 16 metrics"}
	}
	var qs []cm.Query
	for _, s := range q.Metrics {
		p, err := cm.ParseQuery(s)
		if err != nil {
			return siteSelection{}, nil, nil, &monitoring.ErrInvalid{Param: "metric", Msg: err.Error()}
		}
		qs = append(qs, p)
	}
	return sel, filters, qs, nil
}

func seriesNeedsRing(filters []monitoring.Filter, qs []cm.Query) bool {
	needRing := len(filters) > 1 || ringOnly(filters)
	for _, p := range qs {
		needRing = needRing || len(filters) > 0 && !filterMetric(p.Metric.ID)
	}
	return needRing
}

func seriesResolutionAllowed(res string, rings []cm.Ring) bool {
	if res == "" || res == "auto" {
		return true
	}
	if res == string(rings[0].Resolution) {
		return true
	}
	return len(rings) > 1 && res == string(rings[1].Resolution)
}

func (sel siteSelection) seriesParts(filters []monitoring.Filter) readParts {
	parts := readSeries
	if len(filters) == 1 {
		parts = readParts{core: coreAll, top: true, dim: filters[0].Dim}
		if !sel.whole {
			parts.site = sel.id
		}
		if filters[0].Dim == "status_class" {
			parts.top = false
		}
	}
	parts.only = sel.siteToRead()
	return parts
}

// readSeries reads the planned range and passes each bucket with its
// covered span to fn.
func (m nodeView) readSeries(pl seriesReadPlan, sel siteSelection, filters []monitoring.Filter, parts readParts, starts []time.Time, now time.Time, fn func(time.Time, *cm.MetricBucket, float64)) error {
	if pl.ring.Resolution != m.rings[2].Resolution {
		return m.readNodes(pl.ring, pl.from, pl.end.Add(-pl.ring.Step), parts, func(t time.Time, b *cm.MetricBucket) {
			fn(t, b, bucketSpan(t, pl.ring.Step, b.Partial, starts))
		})
	}
	// A partial or lost 10 min bucket (a hard kill) from its minutes
	// while the 1 min ring keeps them (evening measurement 2026-10-29
	// 4.3); a website's filtered series needs its top lists, which
	// only the 10 min ring has.
	var cov coverage
	fine := !(len(filters) == 1 && !sel.whole)
	return m.readFilledMerged(pl.from, pl.end.Add(-pl.ring.Step), now, parts, fine, &cov, fn)
}

// aggregateSeries reads the planned range and merges the buckets per point.
func (m nodeView) aggregateSeries(pl seriesReadPlan, sel siteSelection, filters []monitoring.Filter, parts readParts, starts []time.Time, now time.Time) ([]*seriesPoint, error) {
	points := make([]*seriesPoint, pl.n)
	add := func(t time.Time, b *cm.MetricBucket, span float64) {
		i := int(t.Sub(pl.first) / pl.step)
		if i < 0 || i >= pl.n {
			return
		}
		sb := siteBucket(b, sel)
		if sb == nil {
			return
		}
		if len(filters) == 1 {
			tr, ok := filteredTraffic(sb, filters[0])
			if !ok {
				return
			}
			sb = &cm.MetricBucket{T: sb.T, Resolution: sb.Resolution, StepS: sb.StepS, Partial: sb.Partial, Traffic: tr}
		}
		if points[i] == nil {
			points[i] = &seriesPoint{}
		}
		points[i].add(sb, span)
	}
	if err := m.readSeries(pl, sel, filters, parts, starts, now, add); err != nil {
		return nil, err
	}
	return points, nil
}

// seriesPartial marks partial or current (unwritten) points.
func seriesPartial(points []*seriesPoint, first time.Time, step time.Duration, cur time.Time) []bool {
	partial := make([]bool, len(points))
	anyPartial := false
	for i := range points {
		ps := first.Add(time.Duration(i) * step)
		partial[i] = (points[i] != nil && points[i].partial) || (!cur.Before(ps) && cur.Before(ps.Add(step)))
		anyPartial = anyPartial || partial[i]
	}
	if !anyPartial {
		return nil
	}
	return partial
}

func seriesBuckets(points []*seriesPoint) ([]*cm.MetricBucket, []float64) {
	buckets := make([]*cm.MetricBucket, len(points))
	spans := make([]float64, len(points))
	for i, p := range points {
		if p != nil {
			buckets[i], spans[i] = p.bucket(), p.span
		}
	}
	return buckets, spans
}

func (m nodeView) seriesObjects(object string, buckets []*cm.MetricBucket, kind string) []string {
	if object != "" {
		return []string{object}
	}
	seen := map[string]bool{}
	var out []string
	for _, b := range buckets {
		if b == nil {
			continue
		}
		for _, o := range b.Objects {
			if o.Kind == kind && !seen[o.Object] {
				seen[o.Object] = true
				out = append(out, o.Object)
			}
		}
	}
	if s := m.lastSample.Load(); s != nil {
		for _, o := range s.Objects {
			if o.Kind == kind && !seen[o.Object] {
				seen[o.Object] = true
				out = append(out, o.Object)
			}
		}
	}
	sort.Strings(out)
	return out
}

// seriesList builds at most maxSeries series: the cap ends both loops.
func (m nodeView) seriesList(q monitoring.SeriesQuery, qs []cm.Query, filters []monitoring.Filter, sel siteSelection, buckets []*cm.MetricBucket, spans []float64) []cm.MetricSeries {
	out := []cm.MetricSeries{}
series:
	for _, p := range qs {
		info := p.Metric.Info()
		objs := []string{""}
		if info.PerObject != "none" {
			objs = m.seriesObjects(q.Object, buckets, info.PerObject)
		}
		for _, o := range objs {
			s := cm.MetricSeries{Metric: info.ID, Stat: p.Stat, Kind: info.Kind, Unit: info.Unit, Exact: info.Exact, ErrorBound: info.ErrorBound, Object: o, Values: make([]*float64, len(buckets))}
			if len(filters) == 1 && cm.EstimatedDimensions[filters[0].Dim] || len(filters) == 1 && !sel.whole && filters[0].Dim == "country" {
				s.Exact = false
			}
			if len(filters) == 1 && filters[0].Dim == "status_class" && info.ID != "traffic.requests" {
				s.Exact = false // stopped split by stoppedOfClass, would_block unknown
			}
			for i, b := range buckets {
				if b != nil {
					s.Values[i] = valueOf(b, p, o, spans[i])
				}
			}
			out = append(out, s)
			if len(out) >= maxSeries {
				break series
			}
		}
	}
	return out
}

// bucketSpan is the seconds a bucket covers: a partial bucket after a
// process start only the span from that start to its end (FEAT-11
// measurement finding 9).
func bucketSpan(t time.Time, step time.Duration, partial bool, starts []time.Time) float64 {
	span := step.Seconds()
	if !partial {
		return span
	}
	for _, st := range starts {
		if !st.Before(t) && st.Before(t.Add(step)) {
			span = max(1, t.Add(step).Sub(st).Seconds())
		}
	}
	return span
}

func (e *mergedEstimate) add(p *int64) {
	if p != nil {
		e.sum += *p
		e.n++
	}
}

func (e *mergedEstimate) value() *int64 {
	if e.n == 0 {
		return nil
	}
	v := (e.sum + e.n/2) / e.n
	return &v
}

func (v *mergedValues) add(x *cm.MetricValues) {
	for k, g := range x.Gauges {
		if v.gauges == nil {
			v.gauges = map[string]*gaugeMerge{}
		}
		a := v.gauges[k]
		if a == nil {
			a = &gaugeMerge{min: g.Min, max: g.Max}
			v.gauges[k] = a
		}
		a.sumAvg += g.Avg
		a.min = min(a.min, g.Min)
		a.max = max(a.max, g.Max)
		a.n++
	}
	for k, c := range x.Counters {
		if v.counters == nil {
			v.counters = map[string]float64{}
		}
		v.counters[k] += c
	}
}

func (v *mergedValues) wire() cm.MetricValues {
	var out cm.MetricValues
	if len(v.gauges) > 0 {
		out.Gauges = map[string]cm.GaugeStats{}
		for k, g := range v.gauges {
			out.Gauges[k] = cm.GaugeStats{Avg: g.sumAvg / float64(g.n), Min: g.min, Max: g.max}
		}
	}
	if len(v.counters) > 0 {
		out.Counters = v.counters
	}
	return out
}

func (p *seriesPoint) add(b *cm.MetricBucket, span float64) {
	p.n++
	p.span += span
	p.partial = p.partial || b.Partial
	if p.n == 1 {
		p.first = b
	}
	p.traffic.Add(&b.Traffic)
	for i, h := range []*cm.LatencyHistogram{&b.Latency.Total, &b.Latency.Overhead, &b.Latency.Upstream} {
		for k, v := range h.Counts {
			if p.hist[i] == nil {
				p.hist[i] = map[string]int64{}
			}
			p.hist[i][k] += v
		}
	}
	p.uniq.add(b.Clients.Unique)
	p.fresh.add(b.Clients.New)
	p.day.add(b.Clients.UniqueDay)
	p.bots.add(b.Clients.Bots)
	p.values.add(&b.Values)
	for i := range b.Objects {
		o := &b.Objects[i]
		key := o.Kind + "\x00" + o.Object
		if p.objects == nil {
			p.objects, p.kinds = map[string]*mergedValues{}, map[string]string{}
		}
		a := p.objects[key]
		if a == nil {
			a = &mergedValues{}
			p.objects[key] = a
			p.order = append(p.order, key)
			p.kinds[key] = o.Kind
		}
		a.add(&o.Values)
	}
}

// bucket returns the merged bucket (the bucket itself for one).
func (p *seriesPoint) bucket() *cm.MetricBucket {
	if p.n == 1 {
		return p.first
	}
	b := &cm.MetricBucket{Traffic: p.traffic, Partial: p.partial}
	for i, h := range []*cm.LatencyHistogram{&b.Latency.Total, &b.Latency.Overhead, &b.Latency.Upstream} {
		h.Scheme, h.Counts = cm.HistogramScheme, p.hist[i]
		if h.Counts == nil {
			h.Counts = map[string]int64{}
		}
	}
	b.Clients = cm.BucketClients{Unique: p.uniq.value(), New: p.fresh.value(), UniqueDay: p.day.value(), Bots: p.bots.value()}
	b.Values = p.values.wire()
	for _, k := range p.order {
		obj := k[len(p.kinds[k])+1:]
		b.Objects = append(b.Objects, cm.ObjectValues{Object: obj, Kind: p.kinds[k], Values: p.objects[k].wire()})
	}
	return b
}

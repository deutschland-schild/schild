package impl

import (
	"fmt"
	"sort"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// maxBreakdownBuckets bounds one breakdown: the default 10 min ring (14 d).
const maxBreakdownBuckets = 2016

type mergedEntry struct {
	e          cm.TopEntry
	presentMin int64
}

// breakdownWindow is the ring range one Breakdown reads.
type breakdownWindow struct {
	ring       cm.Ring
	start, end time.Time
	now        time.Time
}

// breakdownSums accumulates the buckets of one breakdown.
type breakdownSums struct {
	by        string
	sel       siteSelection
	view      *sites.View
	single    bool
	estimated bool
	listK     int
	merged    map[string]*mergedEntry
	total     cm.TrafficCounters
	missSum   int64
}

func newBreakdownSums(m nodeView, by string, sel siteSelection) *breakdownSums {
	v := m.view()
	listK := cm.TopK
	if !sel.whole {
		listK = cm.SiteTopK
	}
	return &breakdownSums{
		by:        by,
		sel:       sel,
		view:      v,
		single:    v == nil || v.Protected <= 1,
		estimated: cm.EstimatedDimensions[by] || (!sel.whole && by == "country"),
		listK:     listK,
		merged:    map[string]*mergedEntry{},
	}
}

func breakdownDimension(by string) (valid, ringDim bool) {
	for _, d := range cm.Dimensions {
		valid = valid || d == by
	}
	for _, d := range cm.RingFilterDimensions {
		ringDim = ringDim || d == by
	}
	return valid, ringDim
}

func validateBreakdown(by string, from, to time.Time) (bool, error) {
	valid, ringDim := breakdownDimension(by)
	if !valid && !ringDim {
		return false, &monitoring.ErrInvalid{Param: "by", Msg: "unknown dimension"}
	}
	if !from.Before(to) {
		return false, &monitoring.ErrInvalid{Param: "from", Msg: "from must be before to"}
	}
	return ringDim, nil
}

func (m nodeView) breakdownRange(sel siteSelection, from, to, now time.Time) (breakdownWindow, error) {
	ring := m.rings[1]
	if from.Before(ring.Oldest(now)) || int(to.Sub(from)/ring.Step) > cm.MaxPoints || !sel.whole {
		// Per-website top lists live in the 10 min ring only (FEAT-04).
		ring = m.rings[2]
	}
	if int(to.Sub(from)/ring.Step) > maxBreakdownBuckets {
		return breakdownWindow{}, &monitoring.ErrInvalid{Param: "from", Msg: fmt.Sprintf("at most %d buckets", maxBreakdownBuckets)}
	}
	start, end := ring.Start(from), ring.Start(to.Add(-time.Nanosecond))
	if o := ring.Oldest(now); start.Before(o) {
		start = o
	}
	if sel.none {
		end = start.Add(-ring.Step) // nothing to read
	}
	return breakdownWindow{ring: ring, start: start, end: end, now: now}, nil
}

func breakdownParts(by string, sel siteSelection) readParts {
	parts := readBreakdown(by)
	if !sel.whole {
		parts.core = coreSites // the website's counters are in its part
		parts.site = sel.id
	}
	if by == "status_class" || by == "site" {
		parts.top = false // from the counters
	}
	parts.only = siteToRead(sel)
	if by == "site" {
		// One totals row per bucket, not every website's part (evening
		// measurement 2026-10-29 4.2).
		parts = readParts{core: coreTraffic, siteTotals: true}
	}
	return parts
}

func (m nodeView) readBreakdownBuckets(win breakdownWindow, parts readParts, sel siteSelection, by string, cov *coverage, fn func(time.Time, *cm.MetricBucket)) error {
	if win.ring.Resolution != m.rings[2].Resolution {
		return m.readNodes(win.ring, win.start, win.end, parts, func(t time.Time, b *cm.MetricBucket) {
			cov.add(t, b.Partial, b.GapKind)
			fn(t, b)
		})
	}
	// A partial or lost 10 min bucket (a hard kill) is read from its
	// minutes while the 1 min ring keeps them (evening measurement
	// 2026-10-29 4.3). The 1 min ring has no per-website top lists:
	// a website's list breakdown reads the 10 min bucket as it is
	// (partial).
	fine := sel.whole || by == "site" || by == "status_class"
	return m.readFilledMerged(win.start, win.end, win.now, parts, fine, cov, func(t time.Time, b *cm.MetricBucket, _ float64) { fn(t, b) })
}

func (a *breakdownSums) add(_ time.Time, b0 *cm.MetricBucket) {
	b := siteBucket(b0, a.sel)
	if b == nil {
		return
	}
	a.total.Add(&b.Traffic)
	list := a.listFor(b)
	var min int64
	full := a.estimated && len(list) >= a.listK
	if full {
		min = list[0].Requests
		for _, e := range list {
			min = minInt(min, e.Requests)
		}
		a.missSum += min
	}
	for _, e := range list {
		if e.Requests == 0 && e.Stopped == 0 {
			continue
		}
		x := a.merged[e.Key]
		if x == nil {
			x = &mergedEntry{e: cm.TopEntry{Key: e.Key, Label: e.Label}}
			a.merged[e.Key] = x
		}
		x.e.Requests += e.Requests
		x.e.Stopped += e.Stopped
		x.e.WouldBlock += e.WouldBlock
		x.e.Detections += e.Detections
		x.e.Error += e.Error
		if full {
			x.presentMin += min
		}
		if x.e.Label == "" {
			x.e.Label = e.Label
		}
	}
}

func (a *breakdownSums) listFor(b *cm.MetricBucket) []cm.TopEntry {
	switch a.by {
	case "status_class":
		s := b.Traffic.Status
		return []cm.TopEntry{{Key: "1xx", Requests: s.S1xx}, {Key: "2xx", Requests: s.S2xx}, {Key: "3xx", Requests: s.S3xx},
			{Key: "4xx", Requests: s.S4xx, Stopped: stoppedOfClass(&b.Traffic, "4xx")}, {Key: "5xx", Requests: s.S5xx, Stopped: stoppedOfClass(&b.Traffic, "5xx")}}
	case "site":
		switch {
		case len(b.Sites) > 0:
			var list []cm.TopEntry
			for _, st := range b.Sites {
				list = append(list, cm.TopEntry{Key: st.Site, Requests: st.Traffic.Requests, Stopped: st.Traffic.Stopped, WouldBlock: st.Traffic.WouldBlock})
			}
			return list
		case a.single:
			key := defaultSite
			if a.view != nil && len(a.view.Websites()) > 0 {
				key = a.view.Websites()[0].ID
			}
			return []cm.TopEntry{{Key: key, Requests: b.Traffic.Requests, Stopped: b.Traffic.Stopped, WouldBlock: b.Traffic.WouldBlock}}
		}
	default:
		if b.Top != nil {
			return topList(b.Top, a.by)
		}
	}
	return nil
}

func (a *breakdownSums) items() []cm.TopEntry {
	items := make([]cm.TopEntry, 0, len(a.merged))
	for _, x := range a.merged {
		e := x.e
		if a.estimated {
			// A bucket whose full list does not name this key may have
			// counted it up to the smallest listed count: that is part of
			// the upper bound (requests) and of the overcount (error).
			miss := a.missSum - x.presentMin
			e.Requests += miss
			e.Error += miss
		} else {
			e.Error = 0
		}
		if a.by != "path" {
			e.Detections = 0
		}
		items = append(items, e)
	}
	sortBreakdownItems(items)
	return items
}

// sortBreakdownItems ranks by the guaranteed count (requests - error), then
// by the upper bound: a key seen in a few buckets of a long range carries a
// large error and must not push out keys that are certainly frequent.
func sortBreakdownItems(items []cm.TopEntry) {
	sort.Slice(items, func(i, j int) bool {
		gi, gj := items[i].Requests-items[i].Error, items[j].Requests-items[j].Error
		if gi != gj {
			return gi > gj
		}
		if items[i].Requests != items[j].Requests {
			return items[i].Requests > items[j].Requests
		}
		return items[i].Key < items[j].Key
	})
}

func breakdownTotals(total cm.TrafficCounters, by string) monitoring.BreakdownCounts {
	if by == "rule" {
		return monitoring.BreakdownCounts{Requests: total.Detections, Stopped: total.BlockedWAF, WouldBlock: total.Detections - total.BlockedWAF}
	}
	return monitoring.BreakdownCounts{Requests: total.Requests, Stopped: total.Stopped, WouldBlock: total.WouldBlock}
}

func breakdownTop(items []cm.TopEntry, tot monitoring.BreakdownCounts, top int) ([]cm.TopEntry, monitoring.BreakdownCounts) {
	other := tot
	if top <= 0 {
		top = 20
	}
	if len(items) > top {
		items = items[:top]
	}
	for _, e := range items {
		other.Requests -= e.Requests - e.Error
		other.Stopped -= e.Stopped
		other.WouldBlock -= e.WouldBlock
	}
	other.Requests, other.Stopped, other.WouldBlock = max(0, other.Requests), max(0, other.Stopped), max(0, other.WouldBlock)
	return items, other
}

func minInt(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

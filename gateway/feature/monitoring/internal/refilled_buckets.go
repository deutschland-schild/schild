package internal

import (
	"sort"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

// readFilled reads the 10 min ring over [start, end] for the KPIs and
// totals. The running 10 min bucket is read from its finished minutes, or
// what was stopped a moment ago would be missing for up to 10 minutes. A
// finished 10 min bucket that is partial or missing while its
// minutes are still in the 1 min ring (48 h by default) is read from the
// 1 min ring instead (FEAT-04 fix round 2, re-measurement A 2.2 and D: after a
// hard kill the 10 min bucket in progress lost every request before the
// kill, -34 % "Angriffe gestoppt" over 6 h, while the 1 min ring lost at
// most the last minute). fine false reads the 10 min ring only (the 1 min
// ring has no per-website top lists). fn gets the stored 10 min buckets
// and, for a refilled one, its minute buckets one by one. cov gets every
// 10 min bucket in time order; a bucket built from minutes is partial
// unless all ten minutes are there and complete.
func (m nodeView) readFilled(start, end, now time.Time, parts readParts, fine bool, cov *coverage, fn func(t time.Time, b *cm.MetricBucket)) error {
	return m.fill(start, end, now, parts, fine, cov, false, func(t time.Time, b *cm.MetricBucket, _ float64) { fn(t, b) })
}

// readFilledMerged is readFilled for the breakdowns and series (evening
// measurement 2026-10-29 4.3: after a SIGKILL they read the damaged 10 min
// bucket, -51 %): a refilled bucket comes as one 10 min bucket merged from
// its minutes (mergeBucket: counters exact, top lists as space-saving
// summaries, estimates of distinct clients an upper bound), marked partial
// when a minute is missing or partial. span is the seconds the bucket
// covers (bucketSpan; for a refilled bucket the sum over its minutes).
func (m nodeView) readFilledMerged(start, end, now time.Time, parts readParts, fine bool, cov *coverage, fn func(t time.Time, b *cm.MetricBucket, span float64)) error {
	return m.fill(start, end, now, parts, fine, cov, true, fn)
}

// filledSpan is one 10 min bucket a fill pass saw, for the coverage.
type filledSpan struct {
	t       time.Time
	partial bool
	kind    string
}

// fillSlot collects the 1 min buckets that refill one 10 min bucket
// starting at t.
type fillSlot struct {
	minutes []*cm.MetricBucket
	span    float64
	partial bool
	kind    string
}

func (m nodeView) fill(start, end, now time.Time, parts readParts, fine bool, cov *coverage, merge bool, fn func(t time.Time, b *cm.MetricBucket, span float64)) error {
	ring, ring1 := m.rings[2], m.rings[1]
	cov.step = ring.Step
	oldest1, cur := ring1.Oldest(now), ring.Start(now)
	byMinute := func(t time.Time) bool { return fine && !t.Before(oldest1) && !t.After(cur) }
	starts := m.store.startTimes(start, end.Add(ring.Step))
	var spans []filledSpan
	covered := func() {
		sort.Slice(spans, func(i, j int) bool { return spans[i].t.Before(spans[j].t) })
		for _, s := range spans {
			cov.add(s.t, s.partial, s.kind)
		}
	}
	seen := map[int64]bool{}
	var redo []time.Time
	err := m.readNodes(ring, start, end, parts, func(t time.Time, b *cm.MetricBucket) {
		seen[t.Unix()] = true
		if b.Partial && byMinute(t) {
			redo = append(redo, t)
			return
		}
		spans = append(spans, filledSpan{t, b.Partial, b.GapKind})
		fn(t, b, bucketSpan(t, ring.Step, b.Partial, starts))
	})
	if err != nil {
		return err
	}
	// Only buckets byMinute accepts can be refilled: the walk starts at
	// oldest1 (on the grid of start) and ends with cur, so a range reaching
	// far into the past or future costs no more than the 1 min ring.
	redo = addMissingRedo(redo, seen, byMinute, fine, start, end, oldest1, cur, ring.Step)
	if len(redo) == 0 {
		covered()
		return nil
	}
	// One read of the 1 min ring over the refilled buckets.
	sort.Slice(redo, func(i, j int) bool { return redo[i].Before(redo[j]) })
	slots := make(map[int64]*fillSlot, len(redo))
	for _, t := range redo {
		slots[t.Unix()] = &fillSlot{}
	}
	from := redo[0]
	to := redo[len(redo)-1].Add(ring.Step - ring1.Step)
	err = m.readNodes(ring1, from, to, parts, func(t1 time.Time, b *cm.MetricBucket) {
		s := slots[ring.Start(t1).Unix()]
		if s == nil {
			return
		}
		s.add(t1, b, ring1.Step, starts, merge, fn)
	})
	if err != nil {
		return err
	}
	spans = append(spans, m.applySlots(redo, slots, seen, spans, ring, now, merge, fn)...)
	covered()
	return nil
}

// addMissingRedo appends the starts of 10 min buckets missing from the
// ring while byMinute accepts them. t is the range start, stepped to the
// oldest1 grid because a Duration ends at about 292 years.
func addMissingRedo(redo []time.Time, seen map[int64]bool, byMinute func(time.Time) bool, fine bool, t, end, oldest1, cur time.Time, step time.Duration) []time.Time {
	for t.Before(oldest1) {
		n := oldest1.Sub(t) / step
		if n == 0 {
			break
		}
		t = t.Add(n * step)
	}
	for ; fine && !t.After(end) && !t.After(cur); t = t.Add(step) {
		if !seen[t.Unix()] && byMinute(t) {
			redo = append(redo, t)
		}
	}
	return redo
}

// add notes one 1 min bucket in the fill slot: partial and gap kind
// combine over its minutes, span adds up its coverage. Without merge
// the bucket is passed on right away; with merge it is kept for
// mergeMinutes.
func (s *fillSlot) add(t1 time.Time, b *cm.MetricBucket, step time.Duration, starts []time.Time, merge bool, fn func(t time.Time, b *cm.MetricBucket, span float64)) {
	s.partial = s.partial || b.Partial
	if b.Partial {
		s.kind = worseGap(s.kind, b.GapKind)
	}
	sp := bucketSpan(t1, step, b.Partial, starts)
	s.span += sp
	if merge {
		s.minutes = append(s.minutes, b)
		return
	}
	s.minutes = append(s.minutes, nil) // counted only
	fn(t1, b, sp)
}

// applySlots closes every refilled 10 min bucket: its span goes to the
// coverage and, when merging, the merged bucket goes to fn.
func (m nodeView) applySlots(redo []time.Time, slots map[int64]*fillSlot, seen map[int64]bool, spans []filledSpan, ring cm.Ring, now time.Time, merge bool, fn func(t time.Time, b *cm.MetricBucket, span float64)) []filledSpan {
	step1 := m.rings[1].Step
	for _, t := range redo {
		perBucket := int(ring.Step / step1)
		if t.Equal(ring.Start(now)) {
			// The minutes to come are no gap, and the last finished one may still be on its way
			// into the ring.
			perBucket = int(now.Sub(t)/step1) - 1
		}
		s := slots[t.Unix()]
		n := len(s.minutes)
		if n == 0 && !seen[t.Unix()] {
			continue
		}
		partial := s.partial || n < perBucket
		kind := s.kind
		if n < perBucket {
			kind = worseGap(kind, m.missingKind(t, t.Add(ring.Step)))
		}
		if !partial {
			kind = ""
		}
		spans = append(spans, filledSpan{t, partial, kind})
		if merge && n > 0 {
			fn(t, mergeMinutes(t, ring, s.minutes, partial, kind), s.span)
		}
	}
	return spans
}

// mergeMinutes builds one bucket of ring starting at t from its minute
// buckets (oldest first): mergeBucket for counters, histograms, estimates,
// websites and top lists; server values averaged over all minutes at once.
func mergeMinutes(t time.Time, ring cm.Ring, minutes []*cm.MetricBucket, partial bool, kind string) *cm.MetricBucket {
	dst := minutes[0]
	var vals mergedValues
	objs := map[string]*mergedValues{}
	var order []string
	kinds := map[string]string{}
	for i, b := range minutes {
		vals.add(&b.Values)
		for j := range b.Objects {
			o := &b.Objects[j]
			key := o.Kind + "\x00" + o.Object
			a := objs[key]
			if a == nil {
				a = &mergedValues{}
				objs[key] = a
				order = append(order, key)
				kinds[key] = o.Kind
			}
			a.add(&o.Values)
		}
		if i > 0 {
			mergeBucket(dst, b)
		}
	}
	dst.Values = vals.wire()
	dst.Objects = nil
	for _, k := range order {
		dst.Objects = append(dst.Objects, cm.ObjectValues{Object: k[len(kinds[k])+1:], Kind: kinds[k], Values: objs[k].wire()})
	}
	dst.T, dst.Resolution, dst.StepS, dst.Partial, dst.GapKind = timestamp(t), ring.Resolution, int(ring.Step.Seconds()), partial, kind
	return dst
}

// missingKind is the gap kind of minutes missing in [from, to): restart
// when a start in it (or just after it) followed an orderly shutdown and
// none a hard stop, else lost (no start: a skipped or failed write).
func (m *Monitor) missingKind(from, to time.Time) string {
	if bad, any := m.store.unorderlyStarts(from, to); any && !bad {
		return cm.GapRestart
	}
	return cm.GapLost
}

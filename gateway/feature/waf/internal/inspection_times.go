package internal

import (
	"math"
	"sort"
	"sync"
	"time"
)

// inspectionTimes keeps per-minute histograms of how long the rules took, over the last hour.
type inspectionTimes struct {
	mu    sync.Mutex
	slots [60]timeSlot
}

// timeBounds are the upper bounds of the buckets in milliseconds (exponential, 0.05 ms .. ~13 s).
var timeBounds = func() []float64 {
	var b []float64
	for v := 0.05; v < 15000; v *= 1.25 {
		b = append(b, v)
	}
	return b
}()

type timeSlot struct {
	minute int64
	counts []int64
}

// observe records one duration.
func (l *inspectionTimes) observe(d time.Duration, now time.Time) {
	ms := float64(d) / float64(time.Millisecond)
	i := sort.SearchFloat64s(timeBounds, ms)
	m := now.Unix() / 60
	l.mu.Lock()
	s := &l.slots[m%60]
	if s.minute != m || s.counts == nil {
		s.minute = m
		s.counts = make([]int64, len(timeBounds)+1)
	}
	s.counts[i]++
	l.mu.Unlock()
}

// quantile returns the q-quantile in milliseconds over the last hour (NaN if empty).
func (l *inspectionTimes) quantile(q float64, now time.Time) float64 {
	m := now.Unix() / 60
	agg := make([]int64, len(timeBounds)+1)
	var total int64
	l.mu.Lock()
	for i := range l.slots {
		s := &l.slots[i]
		if s.counts == nil || s.minute <= m-60 || s.minute > m {
			continue
		}
		for j, c := range s.counts {
			agg[j] += c
			total += c
		}
	}
	l.mu.Unlock()
	if total == 0 {
		return math.NaN()
	}
	target := int64(math.Ceil(q * float64(total)))
	var cum int64
	for j, c := range agg {
		cum += c
		if cum >= target {
			if j < len(timeBounds) {
				return timeBounds[j]
			}
			return timeBounds[len(timeBounds)-1]
		}
	}
	return timeBounds[len(timeBounds)-1]
}

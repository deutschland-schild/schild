// Package request_counters counts the requests of the last 24 hours in memory, by what
// became of them.
package request_counters

import (
	"sync"
	"time"
)

// The kinds that are counted.
const (
	Requests = iota
	// Evaluated: the rules saw it.
	Evaluated
	Blocked
	WouldBlock
	Incidents
	numKinds
)

const day = 1440 // minutes

type slot struct {
	minute int64
	n      [numKinds]int64
}

// RequestCounters counts requests per minute over 24 hours. The zero value counts.
type RequestCounters struct {
	mu    sync.Mutex
	slots [day]slot
}

func minuteOf(t time.Time) int64 { return t.Unix() / 60 }

// Add counts n requests of kind at now.
func (r *RequestCounters) Add(kind int, n int64, now time.Time) {
	m := minuteOf(now)
	r.mu.Lock()
	s := &r.slots[m%day]
	if s.minute != m {
		*s = slot{minute: m}
	}
	s.n[kind] += n
	r.mu.Unlock()
}

// Sum returns the count of kind within the last window.
func (r *RequestCounters) Sum(kind int, window time.Duration, now time.Time) int64 {
	m := minuteOf(now)
	from := m - int64(window/time.Minute) + 1
	var total int64
	r.mu.Lock()
	for i := range r.slots {
		s := &r.slots[i]
		if s.minute >= from && s.minute <= m {
			total += s.n[kind]
		}
	}
	r.mu.Unlock()
	return total
}

// Hourly returns 24 hourly sums of kind, oldest first; the last bucket ends
// with the current minute (Overview.series_24h, contracts v0.1).
func (r *RequestCounters) Hourly(kind int, now time.Time) []int64 {
	m := minuteOf(now)
	from := m - day + 1
	out := make([]int64, 24)
	r.mu.Lock()
	for i := range r.slots {
		s := &r.slots[i]
		if s.minute >= from && s.minute <= m {
			out[(s.minute-from)/60] += s.n[kind]
		}
	}
	r.mu.Unlock()
	return out
}

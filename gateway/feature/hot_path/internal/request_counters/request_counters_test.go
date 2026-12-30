package request_counters

import (
	"testing"
	"time"
)

func TestSum(t *testing.T) {
	var r RequestCounters
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	r.Add(Requests, 5, now.Add(-25*time.Hour))
	r.Add(Requests, 3, now.Add(-23*time.Hour))
	r.Add(Requests, 2, now)
	if got := r.Sum(Requests, 24*time.Hour, now); got != 5 {
		t.Fatalf("got %d", got)
	}
	if got := r.Sum(Requests, time.Hour, now); got != 2 {
		t.Fatalf("got %d", got)
	}
}

func TestHourly(t *testing.T) {
	var r RequestCounters
	now := time.Date(2026, 10, 26, 12, 30, 0, 0, time.UTC)
	r.Add(Requests, 2, now)
	r.Add(Requests, 3, now.Add(-59*time.Minute))
	r.Add(Requests, 5, now.Add(-60*time.Minute))
	r.Add(Requests, 7, now.Add(-23*time.Hour-59*time.Minute))
	r.Add(Requests, 11, now.Add(-26*time.Hour-7*time.Minute)) // outside the window (an unused ring slot)
	h := r.Hourly(Requests, now)
	if len(h) != 24 || h[23] != 5 || h[22] != 5 || h[0] != 7 {
		t.Fatalf("hourly %v", h)
	}
	var sum int64
	for _, v := range h {
		sum += v
	}
	if sum != r.Sum(Requests, 24*time.Hour, now) {
		t.Fatalf("hourly sum %d differs from Sum %d", sum, r.Sum(Requests, 24*time.Hour, now))
	}
}

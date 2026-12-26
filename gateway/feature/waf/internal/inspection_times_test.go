package internal

import (
	"math"
	"testing"
	"time"
)

func TestInspectionTimes(t *testing.T) {
	var l inspectionTimes
	now := time.Now()
	if !math.IsNaN(l.quantile(0.95, now)) {
		t.Fatal("empty must be NaN")
	}
	for i := 0; i < 95; i++ {
		l.observe(500*time.Microsecond, now)
	}
	for i := 0; i < 5; i++ {
		l.observe(20*time.Millisecond, now)
	}
	if q := l.quantile(0.95, now); q < 0.5 || q > 0.7 {
		t.Fatalf("p95 %v", q)
	}
	if q := l.quantile(0.99, now); q < 20 || q > 26 {
		t.Fatalf("p99 %v", q)
	}
}

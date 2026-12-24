package request_path

import (
	"testing"
	"time"
)

func TestWatchMissing(t *testing.T) {
	var w proxyWatch
	now := time.Unix(1_800_000_000, 0)
	for range 19 {
		w.Note(now, true)
	}
	if w.Missing(now) {
		t.Fatal("19 requests are not enough")
	}
	w.Note(now, true)
	if !w.Missing(now) {
		t.Fatal("20 of 20 requests should count")
	}
	for range 21 {
		w.Note(now, false)
	}
	if w.Missing(now) {
		t.Fatal("20 of 41 is less than half")
	}
	// The previous slot still counts, the one before it no longer.
	later := now.Add(10 * time.Minute)
	if w.Missing(later) {
		t.Fatal("still less than half in the window")
	}
	var v proxyWatch
	for range 30 {
		v.Note(now, true)
	}
	if !v.Missing(now.Add(10*time.Minute)) || v.Missing(now.Add(25*time.Minute)) {
		t.Fatal("the window is the current and the previous 10 minutes")
	}
}

package internal

import (
	"testing"
	"time"
)

func TestRuleHits(t *testing.T) {
	h := newRuleHits()
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	h.add("930120", now.Add(-30*time.Hour))
	h.add("930120", now.Add(-time.Hour))
	h.add("930120", now)
	if got := h.ofLastDay(now)["930120"]; got != 2 {
		t.Fatal(got)
	}
}

package app

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/store"
)

func persistenceApp(t *testing.T) *App {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &App{Store: st, log: slog.New(slog.DiscardHandler), summaries: map[store.SummaryKey]int{}}
}

func TestSummaryRetry(t *testing.T) {
	a := persistenceApp(t)
	now := time.Now().UTC().Truncate(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a.addSummary("pass", "DE", now)
	a.flushSummaries(ctx)
	a.addSummary("pass", "DE", now)
	a.addSummary("pass", "DE", now.Add(time.Hour))
	a.flushSummaries(t.Context())
	a.flushSummaries(t.Context())
	for since, want := range map[time.Time]int{now: 3, now.Add(time.Hour): 1} {
		totals, err := a.Store.SummaryTotals(t.Context(), since)
		if err != nil || totals["pass"] != want {
			t.Fatalf("since %s: %v, %v, want %d", since, totals, err, want)
		}
	}
}

func TestSummaryRetryIsBounded(t *testing.T) {
	a := persistenceApp(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	now := time.Now()
	for i := range 3 {
		a.addSummary("pass", "DE", now.Add(time.Duration(i)*time.Hour))
		a.flushSummaries(ctx)
	}
	a.flushSummaries(t.Context())
	totals, err := a.Store.SummaryTotals(t.Context(), now)
	if err != nil || totals["pass"] != 1 {
		t.Fatalf("want only last interval, got %v, %v", totals, err)
	}
}

func TestLocalJobsPreserveUnreadableState(t *testing.T) {
	a := persistenceApp(t)
	j := &localJobs{a: a}
	for _, bad := range []string{"{", "null", "[]"} {
		if err := a.Store.Put(t.Context(), localJobsKey, []byte(bad)); err != nil {
			t.Fatal(err)
		}
		if err := j.Put("next", time.Now(), time.Time{}); err == nil {
			t.Fatal("overwrote invalid state")
		}
		raw, err := a.Store.Get(t.Context(), localJobsKey)
		if err != nil || string(raw) != bad {
			t.Fatalf("changed job notes: %s %v", raw, err)
		}
	}
	if err := a.Store.Delete(t.Context(), localJobsKey); err != nil {
		t.Fatal(err)
	}
	if err := j.Put("next", time.Now(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := j.Get("next"); !ok {
		t.Fatal("missing note after recovery")
	}
}

package core

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func persistenceGateway(t *testing.T) *Gateway {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &Gateway{Store: st, Metrics: metrics.NewMetrics(), log: slog.New(slog.DiscardHandler), summaries: map[store.SummaryKey]int{}}
}

func TestSummaryRetry(t *testing.T) {
	gw := persistenceGateway(t)
	now := time.Now().UTC().Truncate(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gw.addSummary("pass", "DE", now)
	gw.flushSummaries(ctx)
	gw.addSummary("pass", "DE", now)
	gw.addSummary("pass", "DE", now.Add(time.Hour))
	gw.flushSummaries(t.Context())
	gw.flushSummaries(t.Context())
	for since, want := range map[time.Time]int{now: 3, now.Add(time.Hour): 1} {
		totals, err := gw.Store.SummaryTotals(t.Context(), since)
		if err != nil || totals["pass"] != want {
			t.Fatalf("since %s: %v, %v, want %d", since, totals, err, want)
		}
	}
}

func TestSummaryRetryIsBounded(t *testing.T) {
	gw := persistenceGateway(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	now := time.Now()
	for i := range 3 {
		gw.addSummary("pass", "DE", now.Add(time.Duration(i)*time.Hour))
		gw.flushSummaries(ctx)
	}
	gw.flushSummaries(t.Context())
	totals, err := gw.Store.SummaryTotals(t.Context(), now)
	if err != nil || totals["pass"] != 1 {
		t.Fatalf("want only last interval, got %v, %v", totals, err)
	}
	// Three intervals failed, each with one request. The last was kept
	// and written, the two before it are counted as lost.
	if got := testutil.ToFloat64(gw.Metrics.SummaryCountsDropped); got != 2 {
		t.Fatalf("dropped counts %v, want 2", got)
	}
}

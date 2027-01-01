package internal

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
)

func testSummaries(t *testing.T) *hourlySummaries {
	t.Helper()
	return newHourlySummaries(openTestStore(t), metrics.NewMetrics(), slog.New(slog.DiscardHandler))
}

// totals are the requests in schild.db by outcome since a time.
func (s *hourlySummaries) totals(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.database.Querier(ctx).QueryContext(ctx, "SELECT outcome, SUM(count) FROM summaries WHERE hour >= ? GROUP BY outcome", since.Unix()/3600)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	totals := map[string]int{}
	for rows.Next() {
		var outcome string
		var n int
		if err := rows.Scan(&outcome, &n); err != nil {
			return nil, err
		}
		totals[outcome] = n
	}
	return totals, rows.Err()
}

func TestSummaryRetry(t *testing.T) {
	s := testSummaries(t)
	now := time.Now().UTC().Truncate(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.CountRequest("pass", "DE", now)
	s.write(ctx)
	s.CountRequest("pass", "DE", now)
	s.CountRequest("pass", "DE", now.Add(time.Hour))
	s.write(t.Context())
	s.write(t.Context())
	for since, want := range map[time.Time]int{now: 3, now.Add(time.Hour): 1} {
		totals, err := s.totals(t.Context(), since)
		if err != nil || totals["pass"] != want {
			t.Fatalf("since %s: %v, %v, want %d", since, totals, err, want)
		}
	}
}

func TestSummaryRetryIsBounded(t *testing.T) {
	s := testSummaries(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	now := time.Now()
	for i := range 3 {
		s.CountRequest("pass", "DE", now.Add(time.Duration(i)*time.Hour))
		s.write(ctx)
	}
	s.write(t.Context())
	totals, err := s.totals(t.Context(), now)
	if err != nil || totals["pass"] != 1 {
		t.Fatalf("want only last interval, got %v, %v", totals, err)
	}
	// Three intervals failed, each with one request. The last was kept
	// and written, the two before it are counted as lost.
	if got := testutil.ToFloat64(s.metrics.SummaryCountsDropped); got != 2 {
		t.Fatalf("dropped counts %v, want 2", got)
	}
}

// A request that ends on a config that was replaced counts too, and the last stop stores what
// was counted.
func TestEveryRequestIsInTheSummaryOfItsHour(t *testing.T) {
	state, database := newTestState(), openTestStore(t)
	before, after := serviceOf(t, state, database), serviceOf(t, state, database)
	request := hot_path.FinishedRequest{Outcome: "blocked"}
	request.Facts.Start = time.Now()
	before.Start()
	before.FinishedStage().Finished(request)
	after.Start()
	before.Stop()
	before.FinishedStage().Finished(request)
	after.Stop()
	if totals, err := state.summaries.totals(t.Context(), request.Facts.Start.Add(-time.Hour)); err != nil || totals["blocked"] != 2 {
		t.Errorf("%v, %v, want 2 blocked requests", totals, err)
	}
}

// A client that left was not blocked, and a panic has no outcome (ADR-0003).
func TestSummaryOfClientGoneAndPanic(t *testing.T) {
	s, now := testSummaries(t), time.Now()
	s.countFinished(&hot_path.FinishedRequest{Outcome: "blocked", LimitCode: hard_limits.ErrClientGone.Code, Facts: hot_path.RequestFacts{Start: now}})
	s.countFinished(&hot_path.FinishedRequest{Panicked: true, Facts: hot_path.RequestFacts{Start: now}})
	s.write(t.Context())
	if totals, err := s.totals(t.Context(), now.Add(-time.Hour)); err != nil || len(totals) != 1 || totals[bodylimit.OutcomeClientGone] != 1 {
		t.Errorf("%v, %v, want 1 request of a client that left", totals, err)
	}
}

// Quiet bypass_waf requests do not count in hourly summaries (whether passed or answered by
// a website lock/maintenance page), while non-quiet bypass_waf, hard limits and incidents do.
func TestSummarySkipsQuietAllowlistExceptHardLimitAndIncident(t *testing.T) {
	s, now := testSummaries(t), time.Now().UTC()
	quietOwn := allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true}
	visibleOwn := allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: false}

	// Suppressed: quiet + passed, quiet + lock page.
	s.countFinished(&hot_path.FinishedRequest{Outcome: "passed", Status: 200, Facts: hot_path.RequestFacts{Start: now, Allowlist: quietOwn}})
	s.countFinished(&hot_path.FinishedRequest{Outcome: "blocked", Status: 503, Answered: true, Facts: hot_path.RequestFacts{Start: now, Allowlist: quietOwn}})
	// Kept: non-quiet bypass_waf, quiet + hard limit, quiet + incident.
	s.countFinished(&hot_path.FinishedRequest{Outcome: "passed", Status: 200, Facts: hot_path.RequestFacts{Start: now, Allowlist: visibleOwn}})
	s.countFinished(&hot_path.FinishedRequest{Outcome: "blocked", Status: 503, LimitCode: "requests_busy", Facts: hot_path.RequestFacts{Start: now, Allowlist: quietOwn}})
	s.countFinished(&hot_path.FinishedRequest{Outcome: "blocked", Status: 403, Incident: decisions.IncidentOfRecord("K7QM-4XWD"), Facts: hot_path.RequestFacts{Start: now, Allowlist: quietOwn}})

	s.write(t.Context())
	totals, err := s.totals(t.Context(), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if totals["passed"] != 1 || totals["blocked"] != 2 || len(totals) != 2 {
		t.Fatalf("totals = %v, want passed=1 blocked=2", totals)
	}
}

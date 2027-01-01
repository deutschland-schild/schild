package internal

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// hourlySummaries are the requests of each hour by outcome and country, without an address, so
// they may stay longer than the events. Requests count in memory, and once a minute the counts
// go to the table summaries.
type hourlySummaries struct {
	database *store.Store
	metrics  *metrics.Metrics
	log      *slog.Logger

	countLock sync.Mutex
	counts    map[summaryKey]int
	// writeLock guards retry. The timer and the shutdown may overlap.
	writeLock sync.Mutex
	retry     map[summaryKey]int
}

// summaryKey is one row of the table summaries.
type summaryKey struct {
	hour    int64 // since 1970
	outcome string
	country string
}

// writeSummariesEvery is how often the counts go to schild.db.
const writeSummariesEvery = time.Minute

func newHourlySummaries(database *store.Store, m *metrics.Metrics, log *slog.Logger) *hourlySummaries {
	return &hourlySummaries{database: database, metrics: m, log: log, counts: map[summaryKey]int{}}
}

// countFinished counts a request once, at its end.
func (s *hourlySummaries) countFinished(request *hot_path.FinishedRequest) {
	if request.Panicked || request.SuppressedByQuietAllowlist() {
		return // it has no outcome, or a quiet bypass_waf entry omits it (RFC-0187)
	}
	outcome := request.Outcome
	if request.LimitCode == hard_limits.ErrClientGone.Code {
		// Nobody blocked this request: the client left or stalled (ADR-0003).
		outcome = bodylimit.OutcomeClientGone
	}
	s.CountRequest(outcome, request.Facts.Geo.Country, request.Facts.Start.Add(request.Duration))
}

func (s *hourlySummaries) CountRequest(outcome, country string, at time.Time) {
	k := summaryKey{hour: at.Unix() / 3600, outcome: outcome, country: country}
	s.countLock.Lock()
	s.counts[k]++
	s.countLock.Unlock()
}

func (s *hourlySummaries) run(ctx context.Context) {
	ticker := time.NewTicker(writeSummariesEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.write(ctx)
		}
	}
}

// write stores what was counted since the last call.
func (s *hourlySummaries) write(ctx context.Context) {
	// Only hold countLock for the swap, never while waiting for SQLite: requests need it.
	s.writeLock.Lock()
	defer s.writeLock.Unlock()
	s.countLock.Lock()
	fresh := s.counts
	s.counts = map[summaryKey]int{}
	s.countLock.Unlock()
	// Keep at most one failed interval. Retry it separately so a persistent
	// outage cannot accumulate an unbounded history or lose fresh counts.
	if len(s.retry) > 0 {
		if _, err := s.add(ctx, s.retry); err != nil {
			s.log.Error("summary retry failed, dropping previous interval", "err", err)
			s.dropped(s.retry)
		}
		s.retry = nil
	}
	if retry, err := s.add(ctx, fresh); err != nil {
		if retry {
			s.retry = fresh
		} else {
			// The commit was tried and its outcome is not known. Writing
			// the interval again could count it twice, so it is given up.
			s.dropped(fresh)
		}
		s.log.Error("write summaries", "err", err, "retry_pending", retry)
	}
}

// dropped counts the requests of an interval that is given up.
func (s *hourlySummaries) dropped(counts map[summaryKey]int) {
	n := 0
	for _, c := range counts {
		n += c
	}
	s.metrics.SummaryCountsDropped.Add(float64(n))
}

// add reports whether the caller can safely retry a failed write. Once the commit was tried
// its outcome may be unknown.
func (s *hourlySummaries) add(ctx context.Context, counts map[summaryKey]int) (retry bool, err error) {
	if len(counts) == 0 {
		return false, nil
	}
	retry = true
	err = s.database.InTx(ctx, func(ctx context.Context) error {
		for k, n := range counts {
			if _, err := s.database.Querier(ctx).ExecContext(ctx, `INSERT INTO summaries(hour, outcome, country, count) VALUES(?,?,?,?)
			ON CONFLICT(hour, outcome, country) DO UPDATE SET count = count + excluded.count`, k.hour, k.outcome, k.country, n); err != nil {
				return err
			}
		}
		retry = false
		return nil
	})
	return retry, err
}

package impl

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// incidentLog is the queue of the incidents and its writer. Like the events, an incident never
// makes a request wait: with a full queue it is dropped and counted.
type incidentLog struct {
	queue   chan *stored_events.Incident
	flushes chan chan struct{} // flush requests
	numbers *aggregator        // ADR-0011 incident aggregation
	// websiteOfHost is Log.WebsiteOfHost.
	websiteOfHost func(host string) string
	metrics       *metrics.Metrics // nil: nothing is counted
	log           *slog.Logger
	now           func() time.Time

	drops       ratelog.Limiter // "incident queue full" (ADR-0011 section 5)
	storeErrors ratelog.Limiter // "store incident"
	hitErrors   ratelog.Limiter // "store incident hits"
}

func newIncidentLog(m *metrics.Metrics, log *slog.Logger) *incidentLog {
	return &incidentLog{queue: make(chan *stored_events.Incident, 4096), flushes: make(chan chan struct{}),
		numbers: newAggregator(storage.MaxOpenAggregates), metrics: m, log: log, now: time.Now}
}

// RunIncidents writes incidents until ctx ends, then those that are still in the queue.
func (l *Log) RunIncidents(ctx context.Context) { l.incidents.run(ctx, l.st) }

func (l *Log) FlushIncidents(ctx context.Context) { l.incidents.flush(ctx) }

func (l *Log) DrawIncident(client netip.Addr, rules []string, limitCode string, at time.Time) (number decisions.Incident, joined bool) {
	key := incidentKey{client: clientip.ClientKey(client), rule: storage.RuleKey(rules, limitCode)}
	if key.client == "" {
		return decisions.NewIncident(), false
	}
	return l.incidents.numbers.assign(key, at.UnixMilli(), decisions.NewIncident)
}

func (l *Log) QueueIncident(incident *stored_events.Incident) { l.incidents.add(incident) }

// LimitOpenIncidents has at most n numbers be shared at once, for a test of that limit.
func (l *Log) LimitOpenIncidents(n int) { l.incidents.numbers = newAggregator(n) }

func (l *incidentLog) add(incident *stored_events.Incident) {
	select {
	case l.queue <- incident:
	default:
		l.drop(incident.Incident)
		l.numbers.forget(incident.Incident)
	}
}

// run writes incidents until ctx ends, then those that are still in the queue. A write goes on
// when ctx ends meanwhile, or the incident taken from the queue would be lost.
func (l *incidentLog) run(ctx context.Context, st *store.Store) {
	writing := context.WithoutCancel(ctx)
	tick := time.NewTicker(ratelog.Interval)
	defer tick.Stop()
	hits := time.NewTicker(aggFlushInterval)
	defer hits.Stop()
	insert := func(in *stored_events.Incident) {
		if in.Site == "" && in.Host != "" && l.websiteOfHost != nil {
			in.Site = l.websiteOfHost(in.Host)
		}
		if err := stored_events.InsertIncident(writing, st, in); err != nil {
			l.storeErrors.LogAt(l.log, l.now(), slog.LevelError, "store incident", "err", err)
		}
	}
	// drain inserts what is queued now, so the hits of a flush find the
	// rows of their incidents.
	drain := func() {
		for {
			select {
			case in := <-l.queue:
				insert(in)
			default:
				return
			}
		}
	}
	for {
		select {
		case <-tick.C:
			l.drops.Flush(l.log, l.now(), slog.LevelWarn, msgIncidentQueueFull)
		case <-hits.C:
			drain()
			l.flushHits(writing, st)
		case done := <-l.flushes:
			drain()
			l.flushHits(writing, st)
			close(done)
		case <-ctx.Done():
			l.drops.Flush(l.log, l.now().Add(ratelog.Interval), slog.LevelWarn, msgIncidentQueueFull)
			drain()
			l.flushHits(writing, st)
			return
		case in := <-l.queue:
			insert(in)
		}
	}
}

// flush has the incident writer (run) store every queued
// incident and fold every pending aggregation hit now, and waits for it
// or ctx. Tests and harnesses use it instead of waiting for the next
// aggFlushInterval tick.
func (l *incidentLog) flush(ctx context.Context) {
	done := make(chan struct{})
	select {
	case l.flushes <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// flushHits folds the pending hits into their rows (one transaction).
func (l *incidentLog) flushHits(ctx context.Context, st *store.Store) {
	if n := l.numbers.dropped.Swap(0); n > 0 {
		if l.metrics != nil {
			l.metrics.IncidentHitsDropped.Add(float64(n))
		}
		l.hitErrors.LogAt(l.log, l.now(), slog.LevelWarn, "incident hits dropped: their count stays too low", "hits", n)
	}
	hits, tries := l.numbers.take()
	if len(hits) == 0 {
		return
	}
	missing, err := stored_events.AddIncidentHits(ctx, st, hits)
	if err != nil {
		l.hitErrors.LogAt(l.log, l.now(), slog.LevelError, "store incident hits", "err", err)
		missing = hits
	}
	l.numbers.retry(missing, tries)
}

// msgIncidentQueueFull is the rate-limited warning of a full incident queue.
const msgIncidentQueueFull = "incident queue full, incidents not stored"

// drop counts an incident that was not stored and logs it at most
// once per ratelog.Interval with the number suppressed (FEAT-04 fix round 2,
// re-measurement C: a flood wrote 589,781 lines, 89 MB in 3 min; ADR-0011
// section 5). Lock-free and allocation-free when suppressed.
func (l *incidentLog) drop(incident decisions.Incident) {
	if n, ok := l.drops.Allow(l.now()); ok {
		l.log.Warn(ratelog.Msg(msgIncidentQueueFull, n), "incident", incident)
	}
}

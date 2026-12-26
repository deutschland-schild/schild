package internal

import (
	"context"
	"crypto/rand"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	event_log "github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// Log is the queue of the events and its writer, and has the one of the incidents. The request path only does a non-blocking
// channel send; when the writer falls behind, events are dropped and
// counted, requests are never slowed down.
type Log struct {
	st        *store.Store
	node      string
	ch        chan *stored_events.EventRow
	m         *metrics.Metrics
	log       *slog.Logger
	bus       *bus
	flushed   chan chan struct{}
	incidents *incidentLog
	// sessionKey makes the session ids of the visitors (session). It lives as long as the
	// process, so nobody can compute them later.
	sessionKey []byte
	// Validate checks each event against events.schema.json before it is
	// written (on in tests; costs ~50 µs per event).
	Validate bool
	// Mirror, when set, receives every written event as one NDJSON line
	// after it is stored (test lab evaluation, see NDJSONMirror).
	Mirror Mirror
	// OnWritten, when set, receives each locally written batch after it is
	// stored (non-blocking hook for event export; never gets peer events).
	OnWritten func([]*stored_events.EventRow)
	// dropped counts events dropped since start (schild internals).
	dropped  atomic.Int64
	lastDrop atomic.Int64 // unix nanos of the last drop
	// WebsiteOfHost is the website of an event that has a Host only, "" for none
	// (FEAT-04). nil: such an event has none.
	WebsiteOfHost func(host string) string
}

// NewLog returns a log for node; call Run to start writing. st may be nil until then. m may be
// nil.
func NewLog(st *store.Store, node string, m *metrics.Metrics, log *slog.Logger) *Log {
	sessionKey := make([]byte, 32)
	_, _ = rand.Read(sessionKey)
	return &Log{sessionKey: sessionKey, st: st, node: node, ch: make(chan *stored_events.EventRow, 8192), m: m, log: log, bus: newBus(), flushed: make(chan chan struct{}), incidents: newIncidentLog(m, log)}
}

// Queue returns the writer queue fill (schild internals).
func (l *Log) Queue() (used, capacity int) { return len(l.ch), cap(l.ch) }

// Dropped returns the number of events dropped since start.
func (l *Log) Dropped() int64 { return l.dropped.Load() }

// LastDropped returns when an event was last dropped (zero: never since
// start); Overview.counters_24h.partial.
func (l *Log) LastDropped() time.Time {
	if n := l.lastDrop.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

func (l *Log) markDropped(n int64) {
	l.dropped.Add(n)
	l.lastDrop.Store(time.Now().UnixNano())
}

func (l *Log) Subscribe() (changed <-chan struct{}, end func()) { return l.bus.Subscribe() }

func (l *Log) NotifySubscribers() { l.bus.Notify() }

// Emit builds a CloudEvent and queues it. It never blocks. It returns the event id.
func (l *Log) Emit(typ string, t time.Time, data any, idx event_log.Index) string {
	return l.EmitWithID("", typ, t, data, idx)
}

// EmitWithID is Emit with a pre-assigned event id ("" = new).
func (l *Log) EmitWithID(id, typ string, t time.Time, data any, idx event_log.Index) string {
	ev := events.New(typ, l.node, t, data)
	if id != "" {
		ev.ID = id
	}
	if l.Validate {
		if err := ev.Validate(); err != nil {
			ratelog.Error(l.log, "local event does not match events.schema.json", "type", typ, "err", err)
			if l.m != nil {
				l.m.EventsDropped.Inc()
				l.markDropped(1)
			}
			return ev.ID
		}
	}
	if idx.Site == "" && idx.Host != "" && l.WebsiteOfHost != nil {
		idx.Site = l.WebsiteOfHost(idx.Host)
	}
	row, err := event_log.RowOf(ev, t, idx)
	if err != nil {
		ratelog.Error(l.log, "marshal event", "err", err)
		return ev.ID
	}
	// The sampled flag sets the value class of the size cap (ADR-0011).
	switch d := data.(type) {
	case events.Request:
		row.Sampled = d.Sampled
	case *events.Request:
		row.Sampled = d != nil && d.Sampled
	case event_log.RequestData:
		row.Sampled = d.Sampled
	}
	select {
	case l.ch <- row:
	default:
		if l.m != nil {
			l.m.EventsDropped.Inc()
			l.markDropped(1)
		}
	}
	return ev.ID
}

// Ingest stores events another node of the group wrote (ADR-0010) and shows
// them to the live subscribers. An event this node holds already is left as
// it is. The Mirror does not get them: it is this node's own record.
func (l *Log) Ingest(ctx context.Context, rows []*stored_events.EventRow) error {
	if len(rows) == 0 {
		return nil
	}
	inserted, err := stored_events.InsertNewEvents(ctx, l.st, rows)
	if err != nil {
		return err
	}
	if len(inserted) > 0 {
		store.AfterCommit(ctx, l.bus.Notify)
	}
	return nil
}

// Run writes batches until ctx ends, then flushes what is queued.
func (l *Log) Run(ctx context.Context) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	batch := make([]*stored_events.EventRow, 0, 512)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		inserted, err := stored_events.InsertNewEvents(wctx, l.st, batch)
		cancel()
		if err != nil {
			ratelog.Error(l.log, "write events", "err", err, "n", len(batch))
			if l.m != nil {
				l.m.EventsDropped.Add(float64(len(batch)))
				l.markDropped(int64(len(batch)))
			}
		} else if len(inserted) > 0 {
			if l.m != nil {
				l.m.EventsWritten.Add(float64(len(inserted)))
			}
			l.bus.Notify()
			if l.Mirror != nil {
				l.Mirror.Write(inserted)
			}
			if l.OnWritten != nil {
				l.OnWritten(inserted)
			}
		}
		batch = make([]*stored_events.EventRow, 0, 512)
	}
	for {
		select {
		case r := <-l.ch:
			batch = append(batch, r)
			if len(batch) >= 512 {
				flush()
			}
		case <-tick.C:
			flush()
		case done := <-l.flushed:
			for drained := false; !drained; {
				select {
				case r := <-l.ch:
					batch = append(batch, r)
				default:
					drained = true
				}
			}
			flush()
			close(done)
		case <-ctx.Done():
			for drained := false; !drained; {
				select {
				case r := <-l.ch:
					batch = append(batch, r)
				default:
					drained = true
				}
			}
			flush()
			return
		}
	}
}

// Flush waits until everything emitted so far is written (tests, shutdown).
func (l *Log) Flush(ctx context.Context) {
	done := make(chan struct{})
	select {
	case l.flushed <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

var (
	_ event_log.EventLog          = (*Log)(nil)
	_ event_log.CalledFromHotPath = (*Log)(nil)
	_ hot_path.FinishedStage      = (*Log)(nil)
)

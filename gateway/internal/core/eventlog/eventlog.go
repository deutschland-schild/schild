// Package eventlog writes local events (contract/events, CloudEvents 1.0)
// asynchronously in batches to the store and publishes them to live
// subscribers (dashboard SSE). The request path only does a non-blocking
// channel send; when the writer falls behind, events are dropped and
// counted, requests are never slowed down.
package eventlog

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// Index carries the columns used for filtering.
type Index struct {
	IP       string
	Country  string
	ASN      uint32
	Method   string
	Host     string
	Path     string
	Status   int
	Score    int
	Outcome  string
	Rules    []string
	Incident string
	Session  string
	UA       string
	Summary  string
	// Site is the website id; empty: resolved from Host by
	// Log.WebsiteOfHost (FEAT-04).
	Site string
}

// Log is the event writer.
type Log struct {
	st      *store.Store
	node    string
	ch      chan *store.EventRow
	m       *metrics.Metrics
	log     *slog.Logger
	bus     *Bus
	flushed chan chan struct{}
	// Validate checks each event against events.schema.json before it is
	// written (on in tests; costs ~50 µs per event).
	Validate bool
	// Mirror, when set, receives every written event as one NDJSON line
	// after it is stored (test lab evaluation, see NDJSONMirror).
	Mirror Mirror
	// OnWritten, when set, receives each locally written batch after it is
	// stored (non-blocking hook for event export; never gets peer events).
	OnWritten func([]*store.EventRow)
	// dropped counts events dropped since start (schild internals).
	dropped  atomic.Int64
	lastDrop atomic.Int64 // unix nanos of the last drop
	// WebsiteOfHost is the website of an event that has a Host only, "" for none
	// (FEAT-04). nil: such an event has none.
	WebsiteOfHost func(host string) string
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

// Mirror receives written events (never on the request path).
type Mirror interface {
	Write(rows []*store.EventRow)
}

// New returns a log for node; call Run to start writing. st may be nil until UseStore.
func New(st *store.Store, node string, m *metrics.Metrics, log *slog.Logger) *Log {
	return &Log{st: st, node: node, ch: make(chan *store.EventRow, 8192), m: m, log: log, bus: NewBus(), flushed: make(chan chan struct{})}
}

// UseMetrics replaces the counters of New, before Run and the first Emit of a request.
func (l *Log) UseMetrics(m *metrics.Metrics) { l.m = m }

// UseStore names the store the events go to. Called before Run.
func (l *Log) UseStore(st *store.Store) { l.st = st }

// UseNode names this gateway in the events in place of the node of New. Called before
// the first Emit.
func (l *Log) UseNode(node string) { l.node = node }

// Bus returns the live subscriber hub.
func (l *Log) Bus() *Bus { return l.bus }

// Emit builds a CloudEvent and queues it. It never blocks. It returns the event id.
func (l *Log) Emit(typ string, t time.Time, data any, idx Index) string {
	return l.EmitWithID("", typ, t, data, idx)
}

// EmitWithID is Emit with a pre-assigned event id ("" = new).
func (l *Log) EmitWithID(id, typ string, t time.Time, data any, idx Index) string {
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
	row, err := RowOf(ev, t, idx)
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
	case RequestData:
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
func (l *Log) Ingest(ctx context.Context, rows []*store.EventRow) error {
	if len(rows) == 0 {
		return nil
	}
	inserted, err := l.st.InsertNewEvents(ctx, rows)
	if err != nil {
		return err
	}
	if len(inserted) > 0 {
		store.AfterCommit(ctx, l.bus.Notify)
	}
	return nil
}

// Source is the CloudEvents source of the events this log writes.
func (l *Log) Source() string { return "schild://" + l.node }

// RowOf returns the stored form of ev with the index columns of idx (for
// writers outside the queue, e.g. `schild dashboard reset-password`).
// t is the time ev was built for (events.New).
func RowOf(ev *events.Event, t time.Time, idx Index) (*store.EventRow, error) {
	body, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return &store.EventRow{ID: ev.ID, Time: t.UTC(), Type: ev.Type, IP: idx.IP, Country: idx.Country, ASN: idx.ASN, Method: idx.Method,
		Host: idx.Host, Path: idx.Path, Status: idx.Status, Score: idx.Score, Outcome: idx.Outcome, Rules: idx.Rules,
		Incident: idx.Incident, Session: idx.Session, UA: idx.UA, Summary: idx.Summary, Body: body, Site: idx.Site}, nil
}

// Run writes batches until ctx ends, then flushes what is queued.
func (l *Log) Run(ctx context.Context) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	batch := make([]*store.EventRow, 0, 512)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		inserted, err := l.st.InsertNewEvents(wctx, batch)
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
		batch = make([]*store.EventRow, 0, 512)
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

// Bus signals committed batches. Subscribers read in database order, so
// concurrent commits may notify in either order and slow readers need one bit.
type Bus struct {
	mu   sync.Mutex
	subs map[chan struct{}]struct{}
}

func NewBus() *Bus { return &Bus{subs: make(map[chan struct{}]struct{})} }

// Subscribe returns a coalescing notification channel and its cleanup.
func (b *Bus) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() { b.mu.Lock(); delete(b.subs, ch); b.mu.Unlock() }
}

func (b *Bus) Notify() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// RequestData is the data of a request event with checked_paths (FEAT-11, FEAT-13
// amendment 2026-10-29: a request schild evaluated more than once lists
// the paths it inspected, 2..4 items). events.Request does not carry the
// field yet.
type RequestData struct {
	events.Request
	CheckedPaths []string `json:"checked_paths,omitempty"`
}

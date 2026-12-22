package export

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// Exporter sends the events of this gateway, and its requests when the config
// asks for them, to each configured sink. Every sink has a queue and a worker of
// its own, so a slow one delays neither the requests nor the other sinks.
//
// It lives as long as its config. A reload makes a new one for the new sinks,
// and the old one sends what it has queued in Stop.
type Exporter struct {
	// Given to New, and never changed.
	cfg     config.Export
	node    string
	metrics *metrics.Metrics
	log     *slog.Logger

	// Made in New.
	workers []*worker // one per sink
	// sending ends with giveUp, when Close does not wait any longer.
	sending context.Context
	giveUp  context.CancelFunc

	// What changes while it runs.
	started atomic.Bool
	wg      sync.WaitGroup // the running workers
	// mu keeps Close from closing a queue somebody is writing to, which would
	// panic. Writers share it, and Close has it only while it closes the queues.
	mu     sync.RWMutex
	closed bool
}

var (
	_ modules.Running       = (*Exporter)(nil)
	_ modules.TakesEvents   = (*Exporter)(nil)
	_ modules.TakesRequests = (*Exporter)(nil)
)

// New builds an Exporter from schild.yaml's export section. Without an enabled
// sink it does nothing. It opens no connection before Start.
func New(cfg config.Export, node string, m *metrics.Metrics, log *slog.Logger) (*Exporter, error) {
	if log == nil {
		log = slog.Default()
	}
	var sinks []Sink
	if cfg.OTLP.Enabled {
		osink, err := NewOTLPSink(cfg.OTLP, node)
		if err != nil {
			return nil, fmt.Errorf("export.otlp: %w", err)
		}
		sinks = append(sinks, osink)
	}
	if cfg.NATS.Enabled {
		ns, err := NewNATSSink(cfg.NATS, node, log)
		if err != nil {
			return nil, fmt.Errorf("export.nats: %w", err)
		}
		sinks = append(sinks, ns)
	}
	return newWithSinks(cfg, node, m, log, sinks...), nil
}

// newWithSinks is New for sinks that exist already, those of a test for example.
func newWithSinks(cfg config.Export, node string, m *metrics.Metrics, log *slog.Logger, sinks ...Sink) *Exporter {
	if log == nil {
		log = slog.Default()
	}
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = config.DefaultExportQueueSize
	}
	bSize := cfg.BatchSize
	if bSize <= 0 {
		bSize = config.DefaultExportBatchSize
	}
	flush := cfg.FlushInterval()
	e := &Exporter{
		cfg:     cfg,
		node:    node,
		metrics: m,
		log:     log,
	}
	e.sending, e.giveUp = context.WithCancel(context.Background())
	for _, s := range sinks {
		e.workers = append(e.workers, &worker{
			sink:    s,
			ch:      make(chan Record, qSize),
			batch:   bSize,
			flush:   flush,
			metrics: m,
			log:     log,
		})
	}
	return e
}

// Start launches one background worker goroutine per sink.
func (e *Exporter) Start() {
	if !e.started.CompareAndSwap(false, true) {
		return
	}
	for _, w := range e.workers {
		e.wg.Add(1)
		go func(w *worker) {
			defer e.wg.Done()
			w.run(e.sending)
		}(w)
	}
}

// TakeEvents queues events. It never waits for a sink: what does not fit into a
// queue is dropped and counted.
func (e *Exporter) TakeEvents(rows []*store.EventRow) {
	if len(e.workers) == 0 || !e.cfg.EventsEnabled() || len(rows) == 0 {
		return
	}
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return
	}
	for _, r := range rows {
		if r == nil {
			continue
		}
		rec := FromEventRow(e.node, e.cfg.IPMode, r)
		e.enqueue(rec)
	}
	e.mu.RUnlock()
}

// WantsRequests reports whether the config exports requests too. Otherwise nobody
// has to hand them over.
func (e *Exporter) WantsRequests() bool { return len(e.workers) > 0 && e.cfg.Streams.Requests }

// TakeRequest queues a request, as TakeEvents does with events.
func (e *Exporter) TakeRequest(r modules.ServedRequest) {
	if !e.WantsRequests() {
		return
	}
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return
	}
	rec := FromRequest(e.node, e.cfg.IPMode, r)
	e.enqueue(rec)
	e.mu.RUnlock()
}

// enqueue puts rec into the queue of every sink that has room. e.mu is held.
func (e *Exporter) enqueue(rec Record) {
	for _, w := range e.workers {
		select {
		case w.ch <- rec:
			if w.metrics != nil {
				w.metrics.ExportQueueLen.WithLabelValues(w.sink.Name()).Set(float64(len(w.ch)))
			}
		default:
			if w.metrics != nil {
				w.metrics.ExportDropped.WithLabelValues(w.sink.Name()).Inc()
			}
		}
	}
}

// stopWait is how long Stop waits for the sinks.
const stopWait = 5 * time.Second

// Stop sends what is queued, for stopWait at most. Only the end of the gateway
// waits for it, a reload does not.
func (e *Exporter) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), stopWait)
	defer cancel()
	e.Close(ctx)
}

// Close stops accepting new records and drains queued batches until ctx
// expires. What is left then is dropped and counted. Each worker closes its sink
// when it ends.
func (e *Exporter) Close(ctx context.Context) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	for _, w := range e.workers {
		close(w.ch)
	}
	e.mu.Unlock()
	defer e.giveUp()

	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Sink delivers a batch of records to one external destination.
type Sink interface {
	Name() string
	// Connect opens a connection that Send would open otherwise. It logs a
	// failure, and Send tries again.
	Connect()
	// Send delivers the records in their order. After an error, sent is how
	// many from the front of batch have arrived for sure.
	Send(ctx context.Context, batch []Record) (sent int, err error)
	Close() error
}

type worker struct {
	sink    Sink
	ch      chan Record
	batch   int
	flush   time.Duration
	metrics *metrics.Metrics
	log     *slog.Logger
}

// run sends until the queue is closed and empty. When ctx ends it drops the rest.
func (w *worker) run(ctx context.Context) {
	defer func() {
		if err := w.sink.Close(); err != nil {
			ratelog.Warn(w.log, "export sink close", "sink", w.sink.Name(), "err", err)
		}
	}()
	w.sink.Connect()
	tick := time.NewTicker(w.flush)
	defer tick.Stop()
	buf := make([]Record, 0, w.batch)
	name := w.sink.Name()

	flush := func() {
		if len(buf) == 0 {
			return
		}
		sent, err := 0, ctx.Err()
		if err == nil {
			sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			sent, err = w.sink.Send(sctx, buf)
			cancel()
		}
		if err != nil {
			ratelog.Warn(w.log, "export send failed", "sink", name, "n", len(buf)-sent, "err", err)
			if w.metrics != nil {
				w.metrics.ExportErrors.WithLabelValues(name).Inc()
				w.metrics.ExportDropped.WithLabelValues(name).Add(float64(len(buf) - sent))
			}
		}
		if w.metrics != nil {
			w.metrics.ExportSent.WithLabelValues(name).Add(float64(sent))
		}
		buf = buf[:0]
		if w.metrics != nil {
			w.metrics.ExportQueueLen.WithLabelValues(name).Set(float64(len(w.ch)))
		}
	}

	for {
		select {
		case rec, ok := <-w.ch:
			if !ok {
				flush()
				return
			}
			buf = append(buf, rec)
			if len(buf) >= w.batch {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

// ReadSecretFile reads a single secret value from path and trims surrounding
// whitespace/newlines. Fails if the file cannot be read or is empty.
func ReadSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("secret file %s is empty", path)
	}
	return s, nil
}

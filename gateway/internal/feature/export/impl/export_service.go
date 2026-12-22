package impl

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
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// ExportService takes records and hands them to the sinks:
//
//   - NewExportService reads the config and the secrets, and opens no connection
//   - Start connects and starts one worker per sink
//   - Stop sends what is still queued, for stopWait at most
//
// It lives as long as its config. A reload makes a new one.
type ExportService struct {
	// dependencies
	cfg     config.Export
	node    string
	metrics *metrics.Metrics
	log     *slog.Logger

	// instantiated
	workers []*worker // one per sink
	// sending ends with giveUp, when close does not wait any longer.
	sending context.Context
	giveUp  context.CancelFunc

	// state
	started atomic.Bool
	wg      sync.WaitGroup // the running workers
	// mu keeps close from closing a queue somebody is writing to, which would
	// panic. Writers share it, and close has it only while it closes the queues.
	mu     sync.RWMutex
	closed bool
}

// sink is one target, such as an OTLP endpoint or a NATS server.
type sink interface {
	Name() string
	// Connect opens a connection that Send would open otherwise. It logs a
	// failure, and Send tries again.
	Connect()
	// Send delivers the records in their order. After an error, sent is how
	// many from the front of batch have arrived for sure.
	Send(ctx context.Context, batch []record) (sent int, err error)
	Close() error
}

// worker sends what is in the queue of one sink, in batches.
type worker struct {
	sink    sink
	ch      chan record
	batch   int
	flush   time.Duration
	metrics *metrics.Metrics
	log     *slog.Logger
}

// NewExportService fails when a secret cannot be read. Without an enabled target the
// ExportService does nothing.
func NewExportService(cfg config.Export, node string, m *metrics.Metrics, log *slog.Logger) (*ExportService, error) {
	if log == nil {
		log = slog.Default()
	}
	var sinks []sink
	if cfg.OTLP.Enabled {
		osink, err := newOTLPSink(cfg.OTLP, node)
		if err != nil {
			return nil, fmt.Errorf("export.otlp: %w", err)
		}
		sinks = append(sinks, osink)
	}
	if cfg.NATS.Enabled {
		ns, err := newNATSSink(cfg.NATS, node, log)
		if err != nil {
			return nil, fmt.Errorf("export.nats: %w", err)
		}
		sinks = append(sinks, ns)
	}
	return newExportServiceWithSinks(cfg, node, m, log, sinks...), nil
}

// newExportServiceWithSinks is NewExportService for sinks that exist already, those of a test for example.
func newExportServiceWithSinks(cfg config.Export, node string, m *metrics.Metrics, log *slog.Logger, sinks ...sink) *ExportService {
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
	e := &ExportService{
		cfg:     cfg,
		node:    node,
		metrics: m,
		log:     log,
	}
	e.sending, e.giveUp = context.WithCancel(context.Background())
	for _, s := range sinks {
		e.workers = append(e.workers, &worker{
			sink:    s,
			ch:      make(chan record, qSize),
			batch:   bSize,
			flush:   flush,
			metrics: m,
			log:     log,
		})
	}
	return e
}

func (e *ExportService) Start() {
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

// OnEventsStored queues events. It never waits for a sink: what does not fit into a
// queue is dropped and counted.
func (e *ExportService) OnEventsStored(rows []*store.EventRow) {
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
		rec := recordOfEvent(e.node, e.cfg.IPMode, r)
		e.enqueue(rec)
	}
	e.mu.RUnlock()
}

// ObservesRequests reports whether served requests are sent at all, that is, whether
// streams.requests is on and there is a sink. If not, OnRequestServed drops them.
func (e *ExportService) ObservesRequests() bool { return len(e.workers) > 0 && e.cfg.Streams.Requests }

// OnRequestServed queues a request, as OnEventsStored does with events.
func (e *ExportService) OnRequestServed(r monitoring.ServedRequest) {
	if !e.ObservesRequests() {
		return
	}
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return
	}
	rec := recordOfRequest(e.node, e.cfg.IPMode, r)
	e.enqueue(rec)
	e.mu.RUnlock()
}

// enqueue puts rec into the queue of every sink that has room. e.mu is held.
func (e *ExportService) enqueue(rec record) {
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

// Stop sends what is queued, for stopWait at most.
func (e *ExportService) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), stopWait)
	defer cancel()
	e.close(ctx)
}

// close stops accepting new records and drains queued batches until ctx
// expires. What is left then is dropped and counted. Each worker closes its sink
// when it ends.
func (e *ExportService) close(ctx context.Context) {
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
	buf := make([]record, 0, w.batch)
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

// readSecretFile reads a single secret value from path and trims surrounding
// whitespace/newlines. Fails if the file cannot be read or is empty.
func readSecretFile(path string) (string, error) {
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

var (
	_ modules.SchildService      = (*ExportService)(nil)
	_ modules.EventLogObserver   = (*ExportService)(nil)
	_ monitoring.RequestObserver = (*ExportService)(nil)
)

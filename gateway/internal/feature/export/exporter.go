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
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// Sink delivers a batch of records to one external destination.
type Sink interface {
	Name() string
	Send(ctx context.Context, batch []Record) error
	Close() error
}

// Dispatcher fans out local events and optional request records to configured
// sinks. Every sink owns a bounded channel and a dedicated background worker.
type Dispatcher struct {
	cfg     config.Export
	node    string
	metrics *metrics.Metrics
	log     *slog.Logger
	workers []*worker

	mu      sync.RWMutex
	closed  bool
	started atomic.Bool
	wg      sync.WaitGroup
}

type worker struct {
	sink    Sink
	ch      chan Record
	batch   int
	flush   time.Duration
	metrics *metrics.Metrics
	log     *slog.Logger
}

// New builds a Dispatcher from schild.yaml's export section. Returns (nil, nil)
// when no sink is enabled.
func New(cfg config.Export, node string, m *metrics.Metrics, log *slog.Logger) (*Dispatcher, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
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
			for _, s := range sinks {
				_ = s.Close()
			}
			return nil, fmt.Errorf("export.nats: %w", err)
		}
		sinks = append(sinks, ns)
	}
	return NewWithSinks(cfg, node, m, log, sinks...), nil
}

// NewWithSinks constructs a Dispatcher with caller-supplied sinks (for tests).
func NewWithSinks(cfg config.Export, node string, m *metrics.Metrics, log *slog.Logger, sinks ...Sink) *Dispatcher {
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
	d := &Dispatcher{
		cfg:     cfg,
		node:    node,
		metrics: m,
		log:     log,
	}
	for _, s := range sinks {
		d.workers = append(d.workers, &worker{
			sink:    s,
			ch:      make(chan Record, qSize),
			batch:   bSize,
			flush:   flush,
			metrics: m,
			log:     log,
		})
	}
	return d
}

// Start launches one background worker goroutine per sink.
func (d *Dispatcher) Start(ctx context.Context) {
	if d == nil || !d.started.CompareAndSwap(false, true) {
		return
	}
	for _, w := range d.workers {
		d.wg.Add(1)
		go func(w *worker) {
			defer d.wg.Done()
			w.run(ctx)
		}(w)
	}
}

// EmitEvents enqueues local security events non-blockingly.
func (d *Dispatcher) EmitEvents(rows []*store.EventRow) {
	if d == nil || !d.cfg.EventsEnabled() || len(rows) == 0 {
		return
	}
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	for _, r := range rows {
		if r == nil {
			continue
		}
		rec := FromEventRow(d.node, d.cfg.IPMode, r)
		d.enqueueLocked(rec)
	}
	d.mu.RUnlock()
}

// EmitRequest enqueues one local request ring entry non-blockingly.
func (d *Dispatcher) EmitRequest(e *reqring.Entry) {
	if d == nil || !d.cfg.Streams.Requests || e == nil {
		return
	}
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	rec := FromRequestEntry(d.node, d.cfg.IPMode, e)
	d.enqueueLocked(rec)
	d.mu.RUnlock()
}

// EmitRecord enqueues a pre-built Record non-blockingly (used in tests).
func (d *Dispatcher) EmitRecord(rec Record) {
	if d == nil {
		return
	}
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	d.enqueueLocked(rec)
	d.mu.RUnlock()
}

func (d *Dispatcher) enqueueLocked(rec Record) {
	for _, w := range d.workers {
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

// Close stops accepting new records, drains queued batches until ctx expires,
// and closes every sink.
func (d *Dispatcher) Close(ctx context.Context) {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	for _, w := range d.workers {
		close(w.ch)
	}
	d.mu.Unlock()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	for _, w := range d.workers {
		if err := w.sink.Close(); err != nil {
			ratelog.Warn(d.log, "export sink close", "sink", w.sink.Name(), "err", err)
		}
	}
}

func (w *worker) run(ctx context.Context) {
	tick := time.NewTicker(w.flush)
	defer tick.Stop()
	buf := make([]Record, 0, w.batch)
	name := w.sink.Name()

	flush := func() {
		if len(buf) == 0 {
			return
		}
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := w.sink.Send(sctx, buf)
		cancel()
		if err != nil {
			ratelog.Warn(w.log, "export send failed", "sink", name, "n", len(buf), "err", err)
			if w.metrics != nil {
				w.metrics.ExportErrors.WithLabelValues(name).Inc()
				w.metrics.ExportDropped.WithLabelValues(name).Add(float64(len(buf)))
			}
		} else if w.metrics != nil {
			w.metrics.ExportSent.WithLabelValues(name).Add(float64(len(buf)))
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
		case <-ctx.Done():
			// Drain already queued records without blocking forever.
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
				default:
					flush()
					return
				}
			}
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

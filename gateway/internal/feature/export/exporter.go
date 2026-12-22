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

// Sink delivers a batch of records to one external destination.
type Sink interface {
	Name() string
	// Connect opens a connection that Send would open otherwise. It logs a
	// failure, and Send tries again.
	Connect()
	Send(ctx context.Context, batch []Record) error
	Close() error
}

// Dispatcher fans out local events and optional request records to configured
// sinks. Every sink owns a bounded channel and a dedicated background worker.
//
// It lives as long as its config. A reload makes a new one for the new sinks,
// and the old one sends what it has queued in Stop.
type Dispatcher struct {
	cfg     config.Export
	node    string
	metrics *metrics.Metrics
	log     *slog.Logger
	workers []*worker
	// sending ends with giveUp, when Close does not wait any longer.
	sending context.Context
	giveUp  context.CancelFunc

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

// New builds a Dispatcher from schild.yaml's export section. Without an enabled
// sink it does nothing. It opens no connection before Start.
func New(cfg config.Export, node string, m *metrics.Metrics, log *slog.Logger) (*Dispatcher, error) {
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
	d.sending, d.giveUp = context.WithCancel(context.Background())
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
func (d *Dispatcher) Start() {
	if !d.started.CompareAndSwap(false, true) {
		return
	}
	for _, w := range d.workers {
		d.wg.Add(1)
		go func(w *worker) {
			defer d.wg.Done()
			w.run(d.sending)
		}(w)
	}
}

// stopWait is how long Stop waits for the sinks. A reload waits as long.
const stopWait = 5 * time.Second

// Stop sends what is queued, for stopWait at most.
func (d *Dispatcher) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), stopWait)
	defer cancel()
	d.Close(ctx)
}

// TakeEvents enqueues local security events non-blockingly.
func (d *Dispatcher) TakeEvents(rows []*store.EventRow) {
	if len(d.workers) == 0 || !d.cfg.EventsEnabled() || len(rows) == 0 {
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

// WantsRequests reports whether the config exports requests too. Otherwise nobody
// has to hand them over.
func (d *Dispatcher) WantsRequests() bool { return len(d.workers) > 0 && d.cfg.Streams.Requests }

// TakeRequest enqueues one local request non-blockingly.
func (d *Dispatcher) TakeRequest(r modules.ServedRequest) {
	if !d.WantsRequests() {
		return
	}
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	rec := FromRequest(d.node, d.cfg.IPMode, r)
	d.enqueueLocked(rec)
	d.mu.RUnlock()
}

// EmitRecord enqueues a pre-built Record non-blockingly (used in tests).
func (d *Dispatcher) EmitRecord(rec Record) {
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

// Close stops accepting new records and drains queued batches until ctx
// expires. What is left then is dropped and counted. Each worker closes its sink
// when it ends.
func (d *Dispatcher) Close(ctx context.Context) {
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
	defer d.giveUp()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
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
	buf := make([]Record, 0, w.batch)
	name := w.sink.Name()

	flush := func() {
		if len(buf) == 0 {
			return
		}
		err := ctx.Err()
		if err == nil {
			sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err = w.sink.Send(sctx, buf)
			cancel()
		}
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
		}
	}
}

var (
	_ modules.Running       = (*Dispatcher)(nil)
	_ modules.TakesEvents   = (*Dispatcher)(nil)
	_ modules.TakesRequests = (*Dispatcher)(nil)
)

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

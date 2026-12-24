package impl

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl/export_record"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl/sink"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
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
	cfg           config.ExportConfig
	gatewayNodeID string
	log           *slog.Logger

	// instantiated
	workers []*exportSinkWorker // one per sink
	// sendContext ends with cancelSending, when drainQueuesAndClose does not wait
	// any longer.
	sendContext   context.Context
	cancelSending context.CancelFunc

	// state
	started        atomic.Bool
	runningWorkers sync.WaitGroup
	// queuesClosedLock keeps drainQueuesAndClose from closing a queue somebody is
	// writing to, which would panic. Writers share it, and drainQueuesAndClose has
	// it only while it closes the queues.
	queuesClosedLock sync.RWMutex
	queuesClosed     bool
}

// exportSinkWorker sends what is in the queue of one sink, in batches.
type exportSinkWorker struct {
	sink          sink.ExportSink
	queue         chan export_record.ExportRecord
	maxBatchSize  int
	flushInterval time.Duration
	metrics       *metrics.Metrics // nil until Connect
	log           *slog.Logger
}

// NewExportService takes the name of a gateway without a group. It fails when a secret cannot be read. Without an enabled target the
// ExportService does nothing.
func NewExportService(cfg config.ExportConfig, gatewayNodeID string, log *slog.Logger) (*ExportService, error) {
	if log == nil {
		log = slog.Default()
	}
	var sinks []sink.ExportSink
	if cfg.OTLP.Enabled {
		otlpSink, err := sink.NewOTLPSink(cfg.OTLP, gatewayNodeID)
		if err != nil {
			return nil, fmt.Errorf("export.otlp: %w", err)
		}
		sinks = append(sinks, otlpSink)
	}
	if cfg.NATS.Enabled {
		natsSink, err := sink.NewNATSSink(cfg.NATS, gatewayNodeID, log)
		if err != nil {
			return nil, fmt.Errorf("export.nats: %w", err)
		}
		sinks = append(sinks, natsSink)
	}
	return newExportServiceWithSinks(cfg, gatewayNodeID, nil, log, sinks...), nil
}

// newExportServiceWithSinks is NewExportService for sinks that exist already, those
// of a test for example.
func newExportServiceWithSinks(cfg config.ExportConfig, gatewayNodeID string, m *metrics.Metrics, log *slog.Logger, sinks ...sink.ExportSink) *ExportService {
	if log == nil {
		log = slog.Default()
	}
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = config.DefaultQueueSize
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = config.DefaultBatchSize
	}
	e := &ExportService{
		cfg:           cfg,
		gatewayNodeID: gatewayNodeID,
		log:           log,
	}
	e.sendContext, e.cancelSending = context.WithCancel(context.Background())
	for _, s := range sinks {
		e.workers = append(e.workers, &exportSinkWorker{
			sink:          s,
			queue:         make(chan export_record.ExportRecord, queueSize),
			maxBatchSize:  batchSize,
			flushInterval: cfg.FlushInterval(),
			metrics:       m,
			log:           log,
		})
	}
	return e
}

// Connect finds the counters, and the name of this gateway in its group.
func (e *ExportService) Connect(builtModules modules.BuiltModules) error {
	with, err := builtModules.FindOrAbsent(metrics.NoMetrics)
	if err != nil {
		return err
	}
	log, err := builtModules.FindOrAbsent(events.NeverWritesEvents)
	if err != nil {
		return err
	}
	log.ObserveEvents(e)
	m := with.Metrics()
	group, err := builtModules.FindOrAbsent(cluster.Alone)
	if err != nil {
		return err
	}
	e.gatewayNodeID = group.Identity().NameInEvents(e.gatewayNodeID)
	for _, w := range e.workers {
		w.metrics = m
		if s, ok := w.sink.(sink.NamesGateway); ok {
			s.NameGateway(e.gatewayNodeID)
		}
	}
	return nil
}

func (*ExportService) StartSlot() modules.StartSlot { return modules.StartSlotListeners }

func (*ExportService) StopSlot() modules.StopSlot { return modules.StopSlotListeners }

func (e *ExportService) Start() {
	if !e.started.CompareAndSwap(false, true) {
		return
	}
	for _, w := range e.workers {
		e.runningWorkers.Add(1)
		go func(w *exportSinkWorker) {
			defer e.runningWorkers.Done()
			w.run(e.sendContext)
		}(w)
	}
}

// OnEventsStored queues events. It never waits for a sink: what does not fit into a
// queue is dropped and counted.
func (e *ExportService) OnEventsStored(rows []*stored_events.EventRow) {
	if len(e.workers) == 0 || !e.cfg.EventsEnabled() || len(rows) == 0 {
		return
	}
	e.queuesClosedLock.RLock()
	if e.queuesClosed {
		e.queuesClosedLock.RUnlock()
		return
	}
	for _, r := range rows {
		if r == nil {
			continue
		}
		record := export_record.NewFromEvent(e.gatewayNodeID, e.cfg.IPMode, r)
		e.enqueueForAllSinks(record)
	}
	e.queuesClosedLock.RUnlock()
}

// ObservesRequests reports whether served requests are sent at all, that is, whether
// streams.requests is on and there is a sink. If not, OnRequestServed drops them.
func (e *ExportService) ObservesRequests() bool { return len(e.workers) > 0 && e.cfg.Streams.Requests }

// OnRequestServed queues a request, as OnEventsStored does with events.
func (e *ExportService) OnRequestServed(r monitoring.ServedRequest) {
	if !e.ObservesRequests() {
		return
	}
	e.queuesClosedLock.RLock()
	if e.queuesClosed {
		e.queuesClosedLock.RUnlock()
		return
	}
	record := export_record.NewFromRequest(e.gatewayNodeID, e.cfg.IPMode, r)
	e.enqueueForAllSinks(record)
	e.queuesClosedLock.RUnlock()
}

// enqueueForAllSinks puts record into the queue of every sink that has room.
// queuesClosedLock is held.
func (e *ExportService) enqueueForAllSinks(record export_record.ExportRecord) {
	for _, w := range e.workers {
		select {
		case w.queue <- record:
			if w.metrics != nil {
				w.metrics.ExportQueueLen.WithLabelValues(w.sink.Name()).Set(float64(len(w.queue)))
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
	e.drainQueuesAndClose(ctx)
}

// drainQueuesAndClose stops accepting new records and drains queued batches until
// ctx expires. What is left then is dropped and counted. Each worker closes its sink
// when it ends.
func (e *ExportService) drainQueuesAndClose(ctx context.Context) {
	e.queuesClosedLock.Lock()
	if e.queuesClosed {
		e.queuesClosedLock.Unlock()
		return
	}
	e.queuesClosed = true
	for _, w := range e.workers {
		close(w.queue)
	}
	e.queuesClosedLock.Unlock()
	defer e.cancelSending()

	done := make(chan struct{})
	go func() {
		e.runningWorkers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// run sends until the queue is closed and empty. When ctx ends it drops the rest.
func (w *exportSinkWorker) run(ctx context.Context) {
	defer func() {
		if err := w.sink.Close(); err != nil {
			ratelog.Warn(w.log, "export sink close", "sink", w.sink.Name(), "err", err)
		}
	}()
	w.sink.Connect()
	flushTicker := time.NewTicker(w.flushInterval)
	defer flushTicker.Stop()
	pendingRecords := make([]export_record.ExportRecord, 0, w.maxBatchSize)
	sinkName := w.sink.Name()

	flush := func() {
		if len(pendingRecords) == 0 {
			return
		}
		sent, err := 0, ctx.Err()
		if err == nil {
			batchContext, cancel := context.WithTimeout(ctx, 15*time.Second)
			sent, err = w.sink.Send(batchContext, pendingRecords)
			cancel()
		}
		if err != nil {
			ratelog.Warn(w.log, "export send failed", "sink", sinkName, "n", len(pendingRecords)-sent, "err", err)
			if w.metrics != nil {
				w.metrics.ExportErrors.WithLabelValues(sinkName).Inc()
				w.metrics.ExportDropped.WithLabelValues(sinkName).Add(float64(len(pendingRecords) - sent))
			}
		}
		if w.metrics != nil {
			w.metrics.ExportSent.WithLabelValues(sinkName).Add(float64(sent))
		}
		pendingRecords = pendingRecords[:0]
		if w.metrics != nil {
			w.metrics.ExportQueueLen.WithLabelValues(sinkName).Set(float64(len(w.queue)))
		}
	}

	for {
		select {
		case record, ok := <-w.queue:
			if !ok {
				flush()
				return
			}
			pendingRecords = append(pendingRecords, record)
			if len(pendingRecords) >= w.maxBatchSize {
				flush()
			}
		case <-flushTicker.C:
			flush()
		}
	}
}

var (
	_ modules.SchildService      = (*ExportService)(nil)
	_ modules.ConnectsToOthers   = (*ExportService)(nil)
	_ events.EventLogObserver    = (*ExportService)(nil)
	_ monitoring.RequestObserver = (*ExportService)(nil)
)

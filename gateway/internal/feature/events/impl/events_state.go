package impl

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// EventsState is the queues of the events and the incidents, the hourly summaries, and the
// loops that store them. It outlives a reload: a request that ends on a config that was
// replaced still lands its event, and no event waits for the loops of the next config.
type EventsState struct {
	*Log

	// instantiated
	mirror    *NDJSONMirror // nil outside of the test lab
	summaries *hourlySummaries

	// state
	connected sync.Once // the storage and the metrics are the same in every config
	// observersLock is held for reading while the observers get a batch, and for writing while
	// those of another config take their place.
	observersLock sync.RWMutex
	observers     []events.EventLogObserver
	// lifecycleLock guards the count of the configs that are started. The loops end with the
	// last one: a config that follows starts before the one before it stops.
	lifecycleLock  sync.Mutex
	startedConfigs int
	loops          background_loops.BackgroundLoops
	endLoops       context.CancelFunc
}

// lastStopWait is how long the last Stop waits until the last events are stored.
const lastStopWait = 10 * time.Second

// maxMirrorBytes bounds the copy of the events in the test lab.
const maxMirrorBytes = 256 << 20

func NewEventsState(c modules.SchildCore) *EventsState {
	s := &EventsState{Log: NewLog(nil, c.Settings.NodeName, nil, c.Log), summaries: newHourlySummaries(nil, nil, c.Log), loops: background_loops.BackgroundLoops{Log: c.Log}}
	s.WebsiteOfHost = func(host string) string { return c.Websites().Resolve(host) }
	s.incidents.websiteOfHost = s.WebsiteOfHost
	s.OnWritten = s.tellObservers
	// Test lab evaluation: mirror local events as an NDJSON file for the
	// evaluator. Never in release builds (the file is outside retention).
	dir := os.Getenv("SCHILD_EVENTS_NDJSON_DIR")
	if dir == "" {
		return s
	}
	if keys.Release {
		c.Log.Warn("SCHILD_EVENTS_NDJSON_DIR is ignored in release builds")
		return s
	}
	mirror, err := openNDJSONMirror(dir, maxMirrorBytes, c.Log)
	if err != nil {
		c.Log.Error("event NDJSON mirror not opened", "dir", dir, "err", err)
		return s
	}
	s.mirror, s.Mirror = mirror, mirror
	c.Log.Warn("TEST LAB: local events are mirrored as NDJSON (full IPs, outside retention)", "dir", dir)
	return s
}

// connect is called by every config. The first one comes before the loops run.
// The name of this gateway in its events stays the one of that config.
func (s *EventsState) connect(database *store.Store, m *metrics.Metrics, identity cluster.Identity) {
	s.connected.Do(func() {
		s.st, s.m, s.incidents.metrics = database, m, m
		s.summaries.database, s.summaries.metrics = database, m
		s.node = identity.NameInEvents(s.node)
	})
}

// tellObservers hands a batch to the observers of the config that runs.
func (s *EventsState) tellObservers(rows []*stored_events.EventRow) {
	s.observersLock.RLock()
	defer s.observersLock.RUnlock()
	for _, o := range s.observers {
		o.OnEventsStored(rows)
	}
}

// start is called for each config that starts, stop for each that stops.
func (s *EventsState) start(observers []events.EventLogObserver) {
	s.observersLock.Lock()
	s.observers = observers
	s.observersLock.Unlock()
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs++; s.startedConfigs > 1 {
		return
	}
	var ctx context.Context
	ctx, s.endLoops = context.WithCancel(context.Background())
	s.loops.Start(ctx, "events", s.Run)
	s.loops.Start(ctx, "incidents", s.RunIncidents)
	s.loops.Start(ctx, "summaries", s.summaries.run)
}

// stop ends the loops with the last config. Everything queued before is stored then, and the
// observers have it.
func (s *EventsState) stop() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs--; s.startedConfigs > 0 {
		return
	}
	s.endLoops()
	if left := s.loops.Wait(lastStopWait); left != nil {
		s.log.Warn("events: the last ones are not stored in time, the gateway ends without waiting for them", "loops", left)
	}
	ctx, done := context.WithTimeout(context.Background(), lastStopWait)
	defer done()
	s.summaries.write(ctx)
	s.closeMirror()
}

func (s *EventsState) closeMirror() {
	if s.mirror != nil {
		s.mirror.Close()
	}
}

// Destruct closes the mirror for a gateway that never started. Otherwise it is closed already.
func (s *EventsState) Destruct() error {
	s.closeMirror()
	return nil
}

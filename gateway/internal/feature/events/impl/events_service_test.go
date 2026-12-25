package impl

import (
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// slowListener is busy with a batch until finish is closed.
type slowListener struct {
	busy, finish chan struct{}
}

func (l *slowListener) OnEventsStored([]*stored_events.EventRow) {
	close(l.busy)
	<-l.finish
}

type countingListener struct{ events atomic.Int64 }

func (l *countingListener) OnEventsStored(rows []*stored_events.EventRow) {
	l.events.Add(int64(len(rows)))
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return database
}

// serviceOf is the event log of one config on state, connected and not started.
func serviceOf(t *testing.T, state *EventsState, database *store.Store, observers ...event_log.EventLogObserver) *EventsService {
	t.Helper()
	s := NewEventsService(state)
	if err := test_config.Load(t, s, test_config.Storage(database)); err != nil {
		t.Fatal(err)
	}
	for _, o := range observers {
		s.ObserveEvents(o)
	}
	return s
}

func newTestState() *EventsState {
	return NewEventsState(modules.SchildCore{Settings: gateway_settings.GatewaySettings{NodeName: "test"}, Log: slog.New(slog.DiscardHandler)})
}

func emitLogin(log event_log.EventLog) string {
	return log.Emit(events.AccessLogin, time.Now(), events.AccessLoginData{Website: "default", AddressPrefix: "198.51.100.0/24"}, event_log.Index{})
}

// TestReloadWaitsForABatchOnItsWay: a module that takes events is stopped when
// it has the batch it is being given, so the batch is not lost. The core stops the old
// modules after the start of the new ones.
func TestReloadWaitsForABatchOnItsWay(t *testing.T) {
	old := &slowListener{busy: make(chan struct{}), finish: make(chan struct{})}
	state, database := newTestState(), openTestStore(t)
	before := serviceOf(t, state, database, old)
	before.Start()
	after := serviceOf(t, state, database)
	emitLogin(before)
	<-old.busy
	replaced := make(chan struct{})
	go func() {
		after.Start()
		close(replaced)
	}()
	select {
	case <-replaced:
		t.Error("the reload did not wait for the batch")
	case <-time.After(50 * time.Millisecond):
	}
	close(old.finish)
	<-replaced
	before.Stop()
	after.Stop()
}

// TestARequestOnAReplacedConfigLandsItsEvent (RFC-0174, 3.13 question 6): a request keeps the
// modules it began with. What it emits after a reload is stored, and goes to the observers of
// the config that runs, once.
func TestARequestOnAReplacedConfigLandsItsEvent(t *testing.T) {
	old, now := new(countingListener), new(countingListener)
	state, database := newTestState(), openTestStore(t)
	before, after := serviceOf(t, state, database, old), serviceOf(t, state, database, now)
	before.Start()
	after.Start()
	before.Stop()
	id := emitLogin(before)
	before.QueueIncident(&stored_events.Incident{Incident: decisions.IncidentOfRecord("K7QM-4XWD"), EventID: id, Time: time.Now(), IP: "198.51.100.7", Status: "blocked"})
	after.Stop() // it stores what is left first
	if _, err := stored_events.GetEvent(t.Context(), database, id); err != nil {
		t.Errorf("the event of the old config is not stored: %v", err)
	}
	if _, err := stored_events.GetIncident(t.Context(), database, decisions.IncidentOfRecord("K7QM-4XWD")); err != nil {
		t.Errorf("the incident of the old config is not stored: %v", err)
	}
	if old.events.Load() != 0 || now.events.Load() != 1 {
		t.Errorf("%d events for the old observer and %d for the new one, want 0 and 1", old.events.Load(), now.events.Load())
	}
}

// A config that was refused never starts. Its Stop must not end the loop, and its observers
// get nothing.
func TestARefusedConfigChangesNothing(t *testing.T) {
	runs, refusedOne := new(countingListener), new(countingListener)
	state, database := newTestState(), openTestStore(t)
	running, refused := serviceOf(t, state, database, runs), serviceOf(t, state, database, refusedOne)
	running.Start()
	refused.Stop()
	emitLogin(running)
	running.Stop()
	if runs.events.Load() != 1 || refusedOne.events.Load() != 0 {
		t.Errorf("%d events for the config that runs and %d for the refused one, want 1 and 0", runs.events.Load(), refusedOne.events.Load())
	}
}

// Without the module nothing is written, and who needs the id of an event still gets one.
func TestNoEventLog(t *testing.T) {
	if id := emitLogin(event_log.NoEventLog); len(id) != 36 {
		t.Errorf("id %q", id)
	}
	if id := event_log.NoEventLog.EmitWithID("known", events.AccessLogin, time.Now(), nil, event_log.Index{}); id != "known" {
		t.Errorf("id %q, want the one given", id)
	}
}

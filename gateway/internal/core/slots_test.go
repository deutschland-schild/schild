//go:build !release

package core_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// slotModule builds itself. It writes down when it starts and stops, and in Stop what the
// gateway still has open.
type slotModule struct {
	start modules.StartSlot
	stop  modules.StopSlot
	steps *slotSteps
	core  modules.SchildCore
	store *store.Store // of Connect
	log   event_log.EventLog
	audit audit_log.AuditLog
}

type slotSteps struct {
	mu       sync.Mutex
	started  []modules.StartSlot
	stopped  []string
	loopRuns atomic.Bool // of a loop of the gateway
}

func (m *slotModule) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	m.core = c
	return m, nil
}

func (m *slotModule) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	m.store = found.Database()
	if m.log, err = builtModules.FindOrAbsent(event_log.NoEventLog); err != nil {
		return err
	}
	m.audit, err = builtModules.FindOrAbsent(audit_log.NoAuditLog(m.store))
	return err
}

func (m *slotModule) StartSlot() modules.StartSlot { return m.start }
func (m *slotModule) StopSlot() modules.StopSlot   { return m.stop }

func (m *slotModule) Start() {
	m.steps.mu.Lock()
	defer m.steps.mu.Unlock()
	m.steps.started = append(m.steps.started, m.start)
}

func (m *slotModule) Stop() {
	var open []string
	if m.steps.loopRuns.Load() {
		open = append(open, "loops")
	}
	if _, _, err := m.audit.List(context.Background(), audit_log.Filter{}, "", 1); err == nil {
		open = append(open, "audit")
	}
	if _, err := m.store.Get(context.Background(), "nothing"); errors.Is(err, store.ErrNotFound) {
		open = append(open, "store")
	}
	m.steps.mu.Lock()
	defer m.steps.mu.Unlock()
	m.steps.stopped = append(m.steps.stopped, fmt.Sprint(m.stop, " ", strings.Join(open, " ")))
	if m.stop == modules.StopSlotFeatures {
		m.log.Emit(events.AccessLogin, time.Now(), events.AccessLoginData{Website: "default", AddressPrefix: "198.51.100.0/24"}, event_log.Index{})
	}
}

// slotListener takes events, and writes down that it got some.
type slotListener struct{ slotModule }

func (m *slotListener) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	_, err := m.slotModule.Build(ctx, c)
	return m, err
}

func (m *slotListener) Connect(builtModules modules.BuiltModules) error {
	log, err := builtModules.FindOrAbsent(event_log.NeverWritesEvents)
	if err != nil {
		return err
	}
	log.ObserveEvents(m)
	return m.slotModule.Connect(builtModules)
}

func (m *slotListener) OnEventsStored([]*stored_events.EventRow) {
	m.steps.mu.Lock()
	defer m.steps.mu.Unlock()
	m.steps.stopped = append(m.steps.stopped, "event")
}

// gatewayWith makes a small gateway with more modules, by their ID.
func gatewayWith(t *testing.T, more map[string]modules.SchildServiceFactory) (*core.Gateway, error) {
	t.Helper()
	h := apptest.New(t, apptest.Options{})
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	build := apptest.NeededModules(t)
	for id, m := range more {
		build.Factories[id] = m
	}
	return core.NewGateway(t.Context(), core.Options{ConfigPath: filepath.Join(h.Dir, "schild.yaml"), Modules: build, NoListeners: true})
}

// The slots alone order the modules, not their IDs: here they run against each other. What
// the gateway ends itself, it ends where the slot of it stands: the last event is written
// before a listener stops, and the loops, the audit log and the store end after everyone
// who may use them.
func TestModulesStartAndStopInTheOrderOfTheirSlots(t *testing.T) {
	steps := new(slotSteps)
	build := map[string]modules.SchildServiceFactory{}
	stop := slices.Collect(modules.StopSlots())
	for i, start := range slices.Collect(modules.StartSlots()) {
		m := slotModule{start: start, stop: stop[i], steps: steps}
		id := fmt.Sprintf("schild.test_%c", 'z'-i)
		if m.stop == modules.StopSlotListeners {
			build[id] = &slotListener{m}
		} else {
			build[id] = &m
		}
	}
	gw, err := gatewayWith(t, build)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	steps.loopRuns.Store(true)
	gw.StartLoop("slot-test", func(ctx context.Context) {
		<-ctx.Done()
		steps.loopRuns.Store(false)
	})
	gw.Stop()
	if want := slices.Collect(modules.StartSlots()); !slices.Equal(steps.started, want) {
		t.Errorf("started %v, want %v", steps.started, want)
	}
	want := []string{
		fmt.Sprint(modules.StopSlotFeatures, " loops audit store"),
		"event", // the event log stops in this slot too, before the module of the test
		fmt.Sprint(modules.StopSlotEvents, " loops audit store"),
		fmt.Sprint(modules.StopSlotListeners, " audit store"),
		fmt.Sprint(modules.StopSlotCluster, " audit store"),
		fmt.Sprint(modules.StopSlotMonitoring, " audit store"),
		fmt.Sprint(modules.StopSlotAuditLog, " store"), // the audit log stops in this slot too, before the module of the test
		fmt.Sprint(modules.StopSlotStorage, " "),       // the storage stops in this slot too, before the module of the test
	}
	if !slices.Equal(steps.stopped, want) {
		t.Errorf("stopped\n%q, want\n%q", steps.stopped, want)
	}
}

// A module that names no slot refuses the config, and the error names the module.
func TestAModuleWithoutASlotIsRefused(t *testing.T) {
	for _, c := range []struct {
		module slotModule
		want   string
	}{
		{slotModule{stop: modules.StopSlotFeatures}, "StartSlot"},
		{slotModule{start: modules.StartSlotFeatures}, "StopSlot"},
	} {
		c.module.steps = new(slotSteps)
		gw, err := gatewayWith(t, map[string]modules.SchildServiceFactory{"schild.test_none": &c.module})
		if err == nil {
			gw.Stop()
		}
		if err == nil || !strings.Contains(err.Error(), "module schild.test_none: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v, want an error that names the module and %s", err, c.want)
		}
	}
}

// Who takes events or requests may only stop after the last one.
func TestTakersOfEventsAndRequestsStopAsListeners(t *testing.T) {
	takers := 0
	for _, m := range apptest.New(t, apptest.Options{}).Gateway.RunningModules() {
		_, takesEvents := m.(event_log.EventLogObserver)
		_, takesRequests := m.(monitoring.RequestObserver)
		if !takesEvents && !takesRequests {
			continue
		}
		takers++
		if m.StopSlot() != modules.StopSlotListeners {
			t.Errorf("%T stops in the slot %d, want StopSlotListeners", m, m.StopSlot())
		}
	}
	if takers == 0 {
		t.Error("no module takes events or requests: the test does not see them any more")
	}
}

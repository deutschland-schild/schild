package core

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
)

// slowListener is a module that is busy with a batch until finish is closed.
type slowListener struct {
	busy, finish chan struct{}
	stopped      atomic.Bool
}

func (*slowListener) StartSlot() modules.StartSlot { return modules.StartSlotListeners }
func (*slowListener) StopSlot() modules.StopSlot   { return modules.StopSlotListeners }
func (*slowListener) Start()                       {}
func (l *slowListener) Stop()                      { l.stopped.Store(true) }
func (l *slowListener) OnEventsStored([]*store.EventRow) {
	close(l.busy)
	<-l.finish
}

// TestReloadWaitsForABatchOnItsWay: a module that takes events is stopped when
// it has the batch it is being given, so the batch is not lost.
func TestReloadWaitsForABatchOnItsWay(t *testing.T) {
	old := &slowListener{busy: make(chan struct{}), finish: make(chan struct{})}
	gw := &Gateway{Gate: new(gate.Gate), loopsCtx: t.Context()}
	gw.modules.Store(&moduleSet{running: []modules.SchildService{old}, takeEvents: []modules.EventLogObserver{old}})
	given, replaced := make(chan struct{}), make(chan struct{})
	go func() { gw.eventsWritten(nil); close(given) }()
	<-old.busy
	go func() { gw.replaceModules(t.Context(), &moduleSet{group: group.Alone}); close(replaced) }()
	select {
	case <-replaced:
		t.Error("the reload did not wait for the batch")
	case <-time.After(50 * time.Millisecond):
	}
	if old.stopped.Load() {
		t.Error("the old module is stopped while it takes a batch")
	}
	close(old.finish)
	<-given
	<-replaced
	if gw.loops.Wait(5*time.Second) != nil || !old.stopped.Load() {
		t.Error("the old module still runs")
	}
}

// slowSender is a module that sends what it has in Stop, until finish is closed.
type slowSender struct {
	finish chan struct{}
}

func (*slowSender) StartSlot() modules.StartSlot     { return modules.StartSlotListeners }
func (*slowSender) StopSlot() modules.StopSlot       { return modules.StopSlotListeners }
func (*slowSender) Start()                           {}
func (s *slowSender) Stop()                          { <-s.finish }
func (*slowSender) OnEventsStored([]*store.EventRow) {}

// TestReloadDoesNotWaitForASlowSender: a target that does not answer holds up no
// reload. The end of the gateway waits for what is still being sent.
func TestReloadDoesNotWaitForASlowSender(t *testing.T) {
	old := &slowSender{finish: make(chan struct{})}
	gw := &Gateway{Gate: new(gate.Gate), loopsCtx: t.Context()}
	gw.modules.Store(&moduleSet{running: []modules.SchildService{old}, takeEvents: []modules.EventLogObserver{old}})
	replaced := make(chan struct{})
	go func() { gw.replaceModules(t.Context(), &moduleSet{group: group.Alone}); close(replaced) }()
	select {
	case <-replaced:
	case <-time.After(5 * time.Second):
		t.Error("the reload waits for the old module")
	}
	if gw.loops.Wait(50*time.Millisecond) == nil {
		t.Error("the gateway would end while the old module still sends")
	}
	close(old.finish)
	if gw.loops.Wait(5*time.Second) != nil {
		t.Error("the old module does not end")
	}
}

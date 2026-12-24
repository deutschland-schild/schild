package core

import (
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// slowSender is a module that sends what it has in Stop, until finish is closed.
type slowSender struct {
	finish chan struct{}
}

func (*slowSender) StartSlot() modules.StartSlot { return modules.StartSlotListeners }
func (*slowSender) StopSlot() modules.StopSlot   { return modules.StopSlotListeners }
func (*slowSender) Start()                       {}
func (s *slowSender) Stop()                      { <-s.finish }

// TestReloadDoesNotWaitForASlowSender: a target that does not answer holds up no
// reload. The end of the gateway waits for what is still being sent.
func TestReloadDoesNotWaitForASlowSender(t *testing.T) {
	old := &slowSender{finish: make(chan struct{})}
	gw := &Gateway{loopsCtx: t.Context()}
	gw.modules.Store(&moduleSet{running: []modules.SchildService{old}})
	replaced := make(chan struct{})
	go func() {
		gw.replaceModules(t.Context(), &moduleSet{takesRequests: hotPathStub{}})
		close(replaced)
	}()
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

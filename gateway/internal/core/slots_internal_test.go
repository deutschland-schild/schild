package core

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
)

// orderedModule tells when it starts and stops. Its slots have the same number.
type orderedModule struct {
	config string
	slot   int
	tell   chan<- string
}

func (m orderedModule) StartSlot() modules.StartSlot { return modules.StartSlot(m.slot) }
func (m orderedModule) StopSlot() modules.StopSlot   { return modules.StopSlot(m.slot) }
func (m orderedModule) Start()                       { m.tell <- fmt.Sprintf("start %s %d", m.config, m.slot) }
func (m orderedModule) Stop()                        { m.tell <- fmt.Sprintf("stop %s %d", m.config, m.slot) }

// A reload starts the new modules in the order of their slots, then it stops the old ones
// in theirs. Those that take events or requests come last.
func TestReloadFollowsTheSlots(t *testing.T) {
	var want []string
	for slot := range modules.StartSlots() {
		want = append(want, fmt.Sprintf("start new %d", slot))
	}
	for slot := range modules.StopSlots() {
		if slot != modules.StopSlotListeners {
			want = append(want, fmt.Sprintf("stop old %d", slot))
		}
	}
	want = append(want, fmt.Sprintf("stop old %d", modules.StopSlotListeners))

	told := make(chan string, len(want))
	modulesOf := func(config string) (all []modules.SchildService) {
		for slot := range modules.StopSlots() {
			all = slices.Insert(all, 0, modules.SchildService(orderedModule{config, int(slot), told}))
		}
		return all
	}
	gw := &Gateway{Gate: new(gate.Gate), loopsCtx: t.Context()}
	gw.modules.Store(&moduleSet{running: modulesOf("old")})
	gw.replaceModules(t.Context(), &moduleSet{running: modulesOf("new"), group: group.Alone})
	if gw.loops.Wait(5*time.Second) != nil {
		t.Fatal("the listeners do not end")
	}
	close(told)
	var got []string
	for step := range told {
		got = append(got, step)
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

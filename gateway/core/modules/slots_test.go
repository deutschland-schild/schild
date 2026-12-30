package modules

import (
	"slices"
	"strings"
	"testing"
)

// The order of the slots is what every module relies on.
func TestSlotsInTheirOrder(t *testing.T) {
	start := []StartSlot{StartSlotStorage, StartSlotAuditLog, StartSlotEvents, StartSlotCluster, StartSlotMonitoring, StartSlotListeners, StartSlotFeatures}
	if got := slices.Collect(StartSlots()); !slices.Equal(got, start) {
		t.Errorf("start %v, want %v", got, start)
	}
	stop := []StopSlot{StopSlotFeatures, StopSlotEvents, StopSlotListeners, StopSlotCluster, StopSlotMonitoring, StopSlotAuditLog, StopSlotStorage}
	if got := slices.Collect(StopSlots()); !slices.Equal(got, stop) {
		t.Errorf("stop %v, want %v", got, stop)
	}
}

type inSlots struct {
	plain
	start StartSlot
	stop  StopSlot
}

func (s inSlots) StartSlot() StartSlot { return s.start }
func (s inSlots) StopSlot() StopSlot   { return s.stop }

func TestCheckSlots(t *testing.T) {
	for _, c := range []struct {
		start StartSlot
		stop  StopSlot
		want  string // in the error, "" for none
	}{
		{StartSlotStorage, StopSlotFeatures, ""},
		{StartSlotFeatures, StopSlotStorage, ""},
		{0, StopSlotFeatures, "StartSlot is 0"},
		{endOfStartSlots, StopSlotFeatures, "StartSlot is 8"},
		{StartSlotFeatures, 0, "StopSlot is 0"},
		{StartSlotFeatures, endOfStopSlots, "StopSlot is 8"},
	} {
		err := CheckSlots(inSlots{start: c.start, stop: c.stop})
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("start %d, stop %d: %v, want %q", c.start, c.stop, err, c.want)
		}
	}
}

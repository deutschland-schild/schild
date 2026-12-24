package modules

import (
	"fmt"
	"iter"
)

// When a module starts and when it stops are two orders, and neither is the reverse of the
// other: the event log starts before those that take events, and ends before them too,
// because they still have to see the last event. So a module names a slot of each.
//
// TEMPORARY: the storage, the audit log and the event log are no modules yet. The core
// starts and stops them itself, where their slot stands (RFC-0174).

// StartSlot says when a module starts. The slots start in the order they stand here, and
// the modules of one slot in no order they may rely on.
type StartSlot int

const (
	StartSlotStorage StartSlot = iota + 1
	StartSlotAuditLog
	StartSlotEvents
	StartSlotCluster // the others find the records of the group
	StartSlotMonitoring
	StartSlotListeners // take events or requests
	StartSlotFeatures  // everyone else

	endOfStartSlots
)

// StopSlot says when a module stops. The slots stop in the order they stand here, and the
// modules of one slot in no order they may rely on.
//
// A reload stops the modules of the config before in the same order, but for
// StopSlotListeners. Those come last, in the background: they may take long to send what
// they still have.
type StopSlot int

const (
	StopSlotFeatures   StopSlot = iota + 1 // they answer nobody any more, and no job runs
	StopSlotEvents                         // writes the last event
	StopSlotListeners                      // have seen the last event and the last request
	StopSlotCluster                        // its loops read the numbers of the monitoring
	StopSlotMonitoring                     // closes the files the numbers go to
	StopSlotAuditLog
	StopSlotStorage // closes schild.db

	endOfStopSlots
)

// StartSlots are all slots in their order.
func StartSlots() iter.Seq[StartSlot] {
	return func(yield func(StartSlot) bool) {
		for slot := StartSlot(1); slot < endOfStartSlots && yield(slot); slot++ {
		}
	}
}

// StopSlots are all slots in their order.
func StopSlots() iter.Seq[StopSlot] {
	return func(yield func(StopSlot) bool) {
		for slot := StopSlot(1); slot < endOfStopSlots && yield(slot); slot++ {
		}
	}
}

// CheckSlots refuses a service with a slot that does not exist, such as the zero value.
// It would never start or never stop, and nothing would say so.
func CheckSlots(service SchildService) error {
	if slot := service.StartSlot(); slot < 1 || slot >= endOfStartSlots {
		return fmt.Errorf("its StartSlot is %d, name one of the modules.StartSlot...", slot)
	}
	if slot := service.StopSlot(); slot < 1 || slot >= endOfStopSlots {
		return fmt.Errorf("its StopSlot is %d, name one of the modules.StopSlot...", slot)
	}
	return nil
}

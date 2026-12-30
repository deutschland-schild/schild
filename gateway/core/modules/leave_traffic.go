package modules

// LeavesTraffic is a service that has other machines send their requests elsewhere before
// the gateway stops.
type LeavesTraffic interface {
	// LeaveTraffic is called once, when the process is about to end, and not for a reload.
	// Everything still works. The stop goes on when it returns.
	LeaveTraffic()
}

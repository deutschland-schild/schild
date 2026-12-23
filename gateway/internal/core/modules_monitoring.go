package core

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// What the gateway does for the module schild.monitoring.

// forMonitoring is TEMPORARY, see modules.ForMonitoring.
func (gw *Gateway) forMonitoring() modules.ForMonitoring {
	return modules.ForMonitoring{
		EvalSlots: func() (used, most int64) {
			return gw.Gate.EvalStats().InFlight, int64(gw.Gate.EvalLimits().MaxConcurrent)
		},
		StoreCapUnreachable: gw.capUnreachable.Load}
}

// showMonitoring gives the numbers to those that are no modules yet. Called once:
// they are the same through every reload.
func (gw *Gateway) showMonitoring(set *moduleSet) {
	if set.monitoring == nil {
		return
	}
	// A nil *T in an interface is not nil, so each is looked at.
	if n := set.monitoring.Numbers(); n != nil {
		gw.Monitor = n
	}
	if r := set.monitoring.Requests(); r != nil {
		gw.Requests = r
	}
}

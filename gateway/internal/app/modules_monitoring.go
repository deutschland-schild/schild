package app

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// What the app does for the module schild.monitoring.

// forMonitoring is TEMPORARY, see modules.ForMonitoring.
func (a *App) forMonitoring() modules.ForMonitoring {
	return modules.ForMonitoring{
		EvalSlots: func() (used, most int64) {
			return a.Gate.EvalStats().InFlight, int64(a.Gate.EvalLimits().MaxConcurrent)
		},
		StoreCapUnreachable: a.capUnreachable.Load, Served: a.requestServed}
}

// showMonitoring gives the numbers to those that are no modules yet. Called once:
// they are the same through every reload.
func (a *App) showMonitoring(set *moduleSet) {
	if set.monitoring == nil {
		return
	}
	// A nil *T in an interface is not nil, so each is looked at.
	if n := set.monitoring.Numbers(); n != nil {
		a.Monitor, a.Dashboard.Monitor, a.AgentAPI.Monitor = n, n, n
	}
	if r := set.monitoring.Requests(); r != nil {
		a.Requests, a.Dashboard.Requests, a.AgentAPI.Requests = r, r, r
	}
}

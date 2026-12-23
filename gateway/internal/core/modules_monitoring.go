package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// What the gateway does for the module schild.monitoring.

// forMonitoring is TEMPORARY, see modules.ForMonitoring.
func (gw *Gateway) forMonitoring() modules.ForMonitoring {
	return modules.ForMonitoring{
		EvalSlots: func() (used, most int64) {
			return gw.Gate.EvalStats().InFlight, int64(gw.Gate.EvalLimits().MaxConcurrent)
		},
		StoreCapUnreachable: gw.Retention.SizeCapUnreachable}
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

// monitoringModule is the ID of the monitoring in Caddy.
const monitoringModule = "schild.monitoring"

// maxTrackedWebsites is how many websites have numbers of their own, 0 for the default.
// The factory says it: the websites are read before a module is built, and no reload
// changes it.
func (gw *Gateway) maxTrackedWebsites() int {
	m, ok := gw.opts.Modules.Factories[monitoringModule].(monitoring.HasStorageBounds)
	if !ok {
		return 0
	}
	return m.StorageBounds().MaxTrackedWebsites
}

// monitoringBounds is what the monitoring that runs may store.
func (gw *Gateway) monitoringBounds() monitoring.StorageBounds {
	if m := gw.modules.Load().monitoring; m != nil {
		return m.StorageBounds()
	}
	return monitoring.StorageBounds{}
}

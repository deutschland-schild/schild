package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// What the gateway does for the module schild.dashboard.

// dashboardListeners are the listeners of the dashboard in loaded: none in a build
// without it.
func dashboardListeners(loaded map[string]modules.SchildServiceFactory) (listeners []dashboard.Listener) {
	for _, m := range loaded {
		if m, ok := m.(dashboard.HasListener); ok {
			listeners = append(listeners, m.Listener())
		}
	}
	return listeners
}

// dashboardListener is the one of the config that runs, switched off without the module.
func (gw *Gateway) dashboardListener() dashboard.Listener {
	return gw.modules.Load().dashboard.Listener()
}

// forDashboard is TEMPORARY, see modules.ForDashboard.
func (gw *Gateway) forDashboard() modules.ForDashboard {
	return modules.ForDashboard{
		Releases: gw.Released,

		SettingsDropped: gw.SettingsDropped,

		Apply:       gw.Apply,
		InstalledAt: gw.InstalledAt,
	}
}

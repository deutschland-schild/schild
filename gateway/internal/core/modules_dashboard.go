package core

import (
	"context"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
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

		Exceptions: gw.listRuleExceptions,
		CreateException: func(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
			return gw.createRuleException(ctx, req, "", "")
		},
		RemoveException: func(ctx context.Context, key string, rules []string) (bool, error) {
			return gw.removeRuleException(ctx, key, rules, "", "", "")
		},
	}
}

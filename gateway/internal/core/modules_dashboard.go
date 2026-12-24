package core

import (
	"context"
	"net/http"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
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
		Ready:       func() bool { return gw.HotPath().Ready() },
		Mode:        func() string { return gw.Config().Mode },
		ClientOf:    func(r *http.Request) clientip.Result { return gw.resolver.Resolve(r) },
		Releases:    gw.Released,
		Requests24h: &gw.counters.Rolling,
		Latency:     &gw.counters.Latency,
		OwnAddress:  gw.ownAddress,

		ProxiesTooBroad: gw.proxiesTooBroad,
		ProxyMissing:    func(now time.Time) bool { return gw.HotPath().ProxyMissing(now) },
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

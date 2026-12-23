package core

import (
	"context"
	"errors"
	"net/http"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// What the gateway does for the module schild.dashboard.

const dashboardModule = "schild.dashboard"

// CheckDashboardModule refuses settings with the dashboard on, which is the
// default, in a build without its module.
func CheckDashboardModule(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) error {
	if loaded[dashboardModule] != nil || !*cfg.Dashboard.Enabled {
		return nil
	}
	return errors.New("dashboard.enabled is true, which is the default, and the module " + dashboardModule + " is not loaded: " + LoadModule + ", or set dashboard.enabled to false")
}

// forDashboard is TEMPORARY, see modules.ForDashboard.
func (gw *Gateway) forDashboard() modules.ForDashboard {
	return modules.ForDashboard{
		SetupCode: gw.setupCode,

		Ready:       gw.Gate.Ready,
		Mode:        func() string { return gw.Gate.Settings().Mode },
		ClientOf:    func(r *http.Request) clientip.Result { return gw.Gate.Settings().Resolver.Resolve(r) },
		Releases:    gw.Gate.Exceptions,
		Requests24h: &gw.Gate.Counters.Rolling,
		Latency:     &gw.Gate.Counters.Latency,
		OwnAddress:  gw.ownAddress,

		ProxiesTooBroad: gw.proxiesTooBroad,
		ProxyMissing:    gw.Gate.Proxies.Missing,
		SettingsDropped: gw.SettingsDropped,

		Apply:              gw.Apply,
		ApplyBehaviour:     gw.ApplyBehaviour,
		ApplyDistributed:   gw.ApplyDistributed,
		SetDashboardLimits: gw.SetDashboardLimits,
		DashboardLimits:    gw.DashboardLimits,
		InstalledAt:        gw.InstalledAt,

		Exceptions: gw.listRuleExceptions,
		CreateException: func(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
			return gw.createRuleException(ctx, req, "", "")
		},
		RemoveException: func(ctx context.Context, key string, rules []string) (bool, error) {
			return gw.removeRuleException(ctx, key, rules, "", "", "")
		},
	}
}

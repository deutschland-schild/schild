package app

import (
	"context"
	"errors"
	"net/http"
	"net/netip"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// What the app does for the module schild.dashboard.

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
func (a *App) forDashboard() modules.ForDashboard {
	d := modules.ForDashboard{
		SetupCode: a.setupCode,

		Ready:       a.Gate.Ready,
		Mode:        func() string { return a.Gate.Settings().Mode },
		ClientOf:    func(r *http.Request) clientip.Result { return a.Gate.Settings().Resolver.Resolve(r) },
		Releases:    a.Gate.Exceptions,
		Requests24h: &a.Gate.Counters.Rolling,
		Latency:     &a.Gate.Counters.Latency,
		OwnAddress:  a.ownAddress,

		ProxiesTooBroad: a.proxiesTooBroad,
		ProxyMissing:    a.Gate.Proxies.Missing,
		SettingsDropped: a.SettingsDropped,

		Apply:              a.Apply,
		ApplyBehaviour:     a.ApplyBehaviour,
		ApplyDistributed:   a.ApplyDistributed,
		SetDashboardLimits: a.SetDashboardLimits,
		DashboardLimits:    a.DashboardLimits,
		InstalledAt:        a.InstalledAt,

		Exceptions: a.listRuleExceptions,
		CreateException: func(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
			return a.createRuleException(ctx, req, "", "")
		},
		RemoveException: func(ctx context.Context, key string, rules []string) (bool, error) {
			return a.removeRuleException(ctx, key, rules, "", "", "")
		},
	}
	if a.Config().Cluster.Enabled {
		// Without cluster.enabled the dashboard answers "single" by itself.
		d.Group = func() modules.GroupStatus { return a.Group().Status() }
		d.ClusterReasons = func() []string { return a.Group().Reasons() }
		d.Erased = func(ctx context.Context, ip netip.Addr, keepIncidents bool) *modules.ErasureNodes {
			return a.Group().Erased(ctx, ip, keepIncidents)
		}
		d.MemberName = func() string {
			if r := a.groupRecords(); r != nil {
				return r.Name()
			}
			return ""
		}
	}
	return d
}

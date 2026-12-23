package core

import (
	"context"
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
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

// DashboardListenerInFile is where the dashboard listens by the config at path, for a
// command that runs next to the gateway. Settings the module refuses are an error. A
// build without the dashboard has none: the address is empty.
func DashboardListenerInFile(path string) (dashboard.Listener, error) {
	for id, m := range caddymodule.Modules() {
		has, ok := m.(dashboard.HasListener)
		if !ok {
			continue
		}
		if err := config_file.ModuleSettings(path, strings.TrimPrefix(id, "schild."), m); err != nil {
			return dashboard.Listener{}, err
		}
		if m, ok := m.(caddy.Provisioner); ok {
			if err := m.Provision(caddy.Context{}); err != nil {
				return dashboard.Listener{}, err
			}
		}
		if m, ok := m.(caddy.Validator); ok {
			if err := m.Validate(); err != nil {
				return dashboard.Listener{}, err
			}
		}
		return has.Listener(), nil
	}
	return dashboard.Listener{}, nil
}

// dashboardListener is the one of the config that runs, switched off without the module.
func (gw *Gateway) dashboardListener() dashboard.Listener {
	if m, ok, _ := modules.Find[dashboard.HasListener](gw.core()); ok {
		return m.Listener()
	}
	return dashboard.Listener{}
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

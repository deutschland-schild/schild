package app

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

// core is what a module gets from this gateway.
func (a *App) core() modules.Core {
	return modules.Core{Store: a.Store, Audit: a.Audit, Events: a.Events, Sites: a.Sites, Metrics: a.Metrics, DataDir: a.dataDir,
		Config: a.Config, Log: a.log, Running: func() []modules.Running { return a.modules }}
}

// newModules makes the modules of the build for this gateway.
func (a *App) newModules() {
	core := a.core()
	core.ForIntegrationAPI = a.forIntegrationAPI()
	for _, id := range slices.Sorted(maps.Keys(a.opts.Modules)) {
		a.modules = append(a.modules, a.opts.Modules[id].New(core))
	}
	// TEMPORARY: the agent API collects them itself once it is a module.
	for _, m := range modules.All[modules.HasAgentRoutes](core) {
		a.AgentAPI.Routes = append(a.AgentAPI.Routes, m.AgentRoutes()...)
	}
}

func (a *App) startModules() {
	for _, m := range a.modules {
		m.Start()
	}
}

func (a *App) stopModules() {
	for _, m := range a.modules {
		m.Stop()
	}
}

// forIntegrationAPI is what the app does for the integration API in place of
// features that are no modules yet. TEMPORARY, see modules.ForIntegrationAPI.
func (a *App) forIntegrationAPI() modules.ForIntegrationAPI {
	return modules.ForIntegrationAPI{Monitor: a.Monitor, Website: a.Dashboard.WebsiteDetail,
		Exceptions: &modules.ExceptionDeps{List: a.portalExceptions,
			Create: func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error) {
				return a.createRuleExceptionBy(ctx, req, contractapi.SetByIntegration, keyID, label)
			},
			Remove: a.removePortalException},
		Allowlist: &modules.AllowlistDeps{
			List: func(ctx context.Context, website string) []modules.AllowlistEntryRecord {
				list := a.portalAllowlistList(ctx, website)
				out := make([]modules.AllowlistEntryRecord, 0, len(list))
				for _, e := range list {
					out = append(out, modules.AllowlistEntryRecord{
						ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
						Level: e.Level, Expires: e.Expires, SetBy: e.SetBy, CreatedAt: e.CreatedAt,
					})
				}
				return out
			},
			Create: func(ctx context.Context, website, ip, cidr, host, label, expires, keyID, keyLabel, actor string) (modules.AllowlistEntryRecord, error) {
				e, err := a.portalAllowlistAdd(ctx, website, ip, cidr, host, label, expires, keyID, keyLabel, actor)
				if err != nil {
					return modules.AllowlistEntryRecord{}, err
				}
				return modules.AllowlistEntryRecord{
					ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
					Level: e.Level, Expires: e.Expires, SetBy: e.SetBy, CreatedAt: e.CreatedAt,
				}, nil
			},
			Remove: a.portalAllowlistRemove,
			IsCap:  func(err error) bool { return errors.Is(err, errAllowlistCap) },
		},
		Blocks: &modules.BlockDeps{
			List: func(ctx context.Context, website string) []modules.WebsiteBlock {
				return integrationWebsiteBlocks(a.portalBlocksList(ctx, website))
			},
			Create: func(ctx context.Context, website, ip, cidr, reason string, dur time.Duration, keyID, keyLabel, actor string) (modules.WebsiteBlock, error) {
				b, err := a.portalBlockCreate(ctx, website, ip, cidr, reason, dur, keyID, keyLabel, actor)
				return integrationWebsiteBlock(b), err
			},
			Remove:  a.portalBlockRemove,
			Release: a.portalBlockRelease,
			IsCap:   func(err error) bool { return errors.Is(err, errBlockCap) },
		},
		Access: &modules.AccessDeps{
			Get: func(website string) (*modules.AccessEntry, *modules.AccessMaintenance) {
				return integrationAccessEntry(a.Access.Lookup(website)), integrationAccessMaintenance(a.Access.MaintenanceOf(website))
			},
			SetAccess: func(ctx context.Context, website string, p access.Protection, password *string, removePassword bool, user string) (*modules.AccessEntry, error) {
				e, err := a.Access.SetAccess(ctx, website, accesslock.Change{
					Protection:     p,
					Password:       password,
					RemovePassword: removePassword,
					Actor:          contractapi.SetByIntegration,
					User:           user,
				})
				return integrationAccessEntry(e), err
			},
			RemoveAccess: func(ctx context.Context, website, user string) (bool, error) {
				return a.Access.RemoveAccess(ctx, website, contractapi.SetByIntegration, user)
			},
			SetMaintenance: func(ctx context.Context, website string, on bool, message, user string) (*modules.AccessMaintenance, error) {
				m, err := a.Access.SetMaintenance(ctx, website, on, message, contractapi.SetByIntegration, user)
				return integrationAccessMaintenance(m), err
			},
		},
	}
}

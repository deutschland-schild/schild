package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// core is what a module gets from this gateway.
func (a *App) core() modules.Core {
	return modules.Core{Store: a.Store, Audit: a.Audit, Events: a.Events, Sites: a.Sites, Metrics: a.Metrics, DataDir: a.dataDir,
		Config: a.Config, Log: a.log, Running: func() []modules.Running { return a.modules }}
}

// newModules makes the modules of the build for this gateway.
func (a *App) newModules(ctx context.Context) error {
	core := a.core()
	core.ForIntegrationAPI = a.forIntegrationAPI()
	if err := a.checkLockModule(ctx); err != nil {
		return err
	}
	for _, id := range slices.Sorted(maps.Keys(a.opts.Modules)) {
		m, err := a.opts.Modules[id].New(ctx, core)
		if err != nil {
			return fmt.Errorf("module %s: %w", id, err)
		}
		a.modules = append(a.modules, m)
	}
	a.Gate.Guards = modules.All[modules.Guard](core)
	// TEMPORARY: the agent API and the dashboard collect them themselves once
	// they are modules.
	for _, m := range modules.All[modules.HasAgentRoutes](core) {
		a.AgentAPI.Routes = append(a.AgentAPI.Routes, m.AgentRoutes()...)
	}
	for _, m := range modules.All[dashboard.HasRoutes](core) {
		a.Dashboard.ModuleRoutes = append(a.Dashboard.ModuleRoutes, m.DashboardRoutes()...)
	}
	return nil
}

// The access locks in schild.db, as feature/accesslock stores them. The core
// knows them by name, because a build without the module must not serve a
// locked website.
const (
	locksKey    = "access_protections_v1"
	locksModule = "schild.accesslock"
)

// checkLockModule refuses to start a gateway that has locks stored and no
// module that enforces them (RFC-0153, AC-11).
func (a *App) checkLockModule(ctx context.Context) error {
	if a.opts.Modules[locksModule] != nil {
		return nil
	}
	raw, err := a.Store.Get(ctx, locksKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("access locks: %w", err)
	}
	var st struct {
		Entries     map[string]json.RawMessage `json:"entries"`
		Maintenance map[string]json.RawMessage `json:"maintenance"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("access locks: %w", err)
	}
	locked := slices.AppendSeq(slices.Collect(maps.Keys(st.Entries)), maps.Keys(st.Maintenance))
	if len(locked) == 0 {
		return nil
	}
	slices.Sort(locked)
	return fmt.Errorf("the access lock or the maintenance mode is on for %s, and this Caddy was built without the module %s, so nothing would enforce it: build it with github.com/deutschland-schild/schild/gateway/caddyplugin/standard, or end the locks with a build that has the module (schild lock off WEBSITE)", strings.Join(slices.Compact(locked), ", "), locksModule)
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
	}
}

package app

import (
	"context"
	"errors"
	"sort"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
)

// Who changed a setting of a website.
const (
	AccessByDashboard = "dashboard"
	AccessByCLI       = "cli"
)

// ErrAccessWebsite: the website is unknown here.
var ErrAccessWebsite = errors.New("unknown website")

// AccessList returns the protections in force, by website.
func (a *App) AccessList() []host_commands.AccessInfo {
	st := a.Access.State()
	out := make([]host_commands.AccessInfo, 0, len(st.Entries))
	for id, e := range st.Entries {
		p := e.Protection
		out = append(out, host_commands.AccessInfo{Website: id, Scope: p.Scope, Paths: p.Paths, Except: p.Except, Password: p.Password,
			Addresses: p.Addresses, OwnNetworks: p.OwnNetworks})
	}
	for id := range st.Maintenance {
		out = append(out, host_commands.AccessInfo{Website: id, Scope: access.ScopeSite, OwnNetworks: true, Maintenance: true})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Website != out[j].Website {
			return out[i].Website < out[j].Website
		}
		return out[i].Maintenance && !out[j].Maintenance
	})
	return out
}

// dashboardAccess connects the dashboard with the access lock.
func (a *App) dashboardAccess() dashboard.AccessFuncs {
	return dashboard.AccessFuncs{
		Entry: func(website string) *dashboard.AccessEntry { return dashboardAccessEntry(a.Access.Lookup(website)) },
		Set: func(ctx context.Context, website string, in dashboard.AccessProtectionInput, user string) (*dashboard.AccessEntry, error) {
			e, err := a.Access.SetAccess(ctx, website, accesslock.Change{Protection: access.Protection{Scope: in.Scope, Paths: in.Paths, Except: in.Except,
				Addresses: in.Addresses, OwnNetworks: in.OwnNetworks, Message: in.Message},
				Password: in.Password, RemovePassword: in.RemovePassword, Actor: AccessByDashboard, User: user})
			return dashboardAccessEntry(e), err
		},
		Remove: func(ctx context.Context, website, user string) error {
			_, err := a.Access.RemoveAccess(ctx, website, AccessByDashboard, user)
			return err
		},
		Maintenance: func(website string) *dashboard.AccessMaintenance {
			return dashboardAccessMaintenance(a.Access.MaintenanceOf(website))
		},
		SetMaintenance: func(ctx context.Context, website string, on bool, message, user string) (*dashboard.AccessMaintenance, error) {
			m, err := a.Access.SetMaintenance(ctx, website, on, message, AccessByDashboard, user)
			return dashboardAccessMaintenance(m), err
		},
	}
}

// accessControl answers the access operations of the control socket.
func (a *App) accessControl(ctx context.Context, req host_commands.Request) host_commands.Response {
	switch req.Op {
	case host_commands.OpAccessSet:
		if req.Access == nil {
			return host_commands.Response{Error: "no protection given"}
		}
		s := req.Access
		c := accesslock.Change{Protection: access.Protection{Scope: s.Scope, Paths: s.Paths, Except: s.Except, Addresses: s.Addresses,
			OwnNetworks: s.OwnNetworks, Message: s.Message}, Actor: AccessByCLI, User: req.HostUser}
		if s.Password != "" {
			c.Password = &s.Password
		}
		if _, err := a.Access.SetAccess(ctx, req.Website, c); err != nil {
			return host_commands.Response{Error: err.Error()}
		}
	case host_commands.OpAccessRemove:
		if _, ok := a.Sites.View().Website(req.Website); !ok && a.Access.Lookup(req.Website) == nil && a.Access.MaintenanceOf(req.Website) == nil {
			return host_commands.Response{Error: accesslock.ErrWebsite.Error()}
		}
		removed, err := a.Access.RemoveAccess(ctx, req.Website, AccessByCLI, req.HostUser)
		if err != nil {
			return host_commands.Response{Error: err.Error()}
		}
		// The way back in from the host ends the maintenance mode too (FEAT-09):
		// whoever is locked out must not need to know which of the two it was.
		if a.Access.MaintenanceOf(req.Website) != nil {
			if _, err := a.Access.SetMaintenance(ctx, req.Website, false, "", AccessByCLI, req.HostUser); err != nil {
				return host_commands.Response{Error: err.Error()}
			}
			removed = true
		}
		return host_commands.Response{OK: true, Removed: removed, Access: a.AccessList()}
	}
	return host_commands.Response{OK: true, Access: a.AccessList()}
}

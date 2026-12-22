package accesslock

import (
	"context"
	"sort"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// HostCommands are `schild lock on`, `off` and `status`. `off` ends a
// maintenance mode too, with an audit entry of its own.
func (a *Service) HostCommands() []host_commands.Command {
	return []host_commands.Command{
		{Op: host_commands.OpAccessSet, Operation: "lock on", Handler: a.lockOn},
		{Op: host_commands.OpAccessRemove, Operation: "lock off", Handler: a.lockOff},
		{Op: host_commands.OpAccessList, Handler: a.lockStatus},
	}
}

func (a *Service) lockOn(ctx context.Context, req host_commands.Request) host_commands.Response {
	if req.Access == nil {
		return host_commands.Response{Error: "no protection given"}
	}
	s := req.Access
	c := Change{Protection: access.Protection{Scope: s.Scope, Paths: s.Paths, Except: s.Except, Addresses: s.Addresses,
		OwnNetworks: s.OwnNetworks, Message: s.Message}, Actor: setByCLI, User: req.HostUser}
	if s.Password != "" {
		c.Password = &s.Password
	}
	if _, err := a.SetAccess(ctx, req.Website, c); err != nil {
		return host_commands.Response{Error: err.Error()}
	}
	return host_commands.Response{OK: true, Access: a.list()}
}

func (a *Service) lockOff(ctx context.Context, req host_commands.Request) host_commands.Response {
	if _, ok := a.core.Sites.View().Website(req.Website); !ok && a.Lookup(req.Website) == nil && a.MaintenanceOf(req.Website) == nil {
		return host_commands.Response{Error: ErrWebsite.Error()}
	}
	removed, err := a.RemoveAccess(ctx, req.Website, setByCLI, req.HostUser)
	if err != nil {
		return host_commands.Response{Error: err.Error()}
	}
	// The way back in from the host ends the maintenance mode too (FEAT-09):
	// whoever is locked out must not need to know which of the two it was.
	if a.MaintenanceOf(req.Website) != nil {
		if _, err := a.SetMaintenance(ctx, req.Website, false, "", setByCLI, req.HostUser); err != nil {
			return host_commands.Response{Error: err.Error()}
		}
		removed = true
	}
	return host_commands.Response{OK: true, Removed: removed, Access: a.list()}
}

func (a *Service) lockStatus(context.Context, host_commands.Request) host_commands.Response {
	return host_commands.Response{OK: true, Access: a.list()}
}

// list returns the protections in force, by website.
func (a *Service) list() []host_commands.AccessInfo {
	st := a.Current()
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

var _ host_commands.HasCommands = (*Service)(nil)

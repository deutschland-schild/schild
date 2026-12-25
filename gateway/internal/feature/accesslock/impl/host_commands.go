package impl

import (
	"context"
	"sort"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

// HostCommands are `schild lock on`, `off` and `status`. `off` ends a
// maintenance mode too, with an audit entry of its own.
func (a *AccessLockService) HostCommands() []host_commands.Command {
	return []host_commands.Command{
		{Op: host_commands.OpAccessSet, Operation: "lock on", Handler: a.lockOn},
		{Op: host_commands.OpAccessRemove, Operation: "lock off", Handler: a.lockOff},
		{Op: host_commands.OpAccessList, Handler: a.lockStatus},
	}
}

func (a *AccessLockService) lockOn(ctx context.Context, req host_commands.Request) host_commands.Response {
	if req.Access == nil {
		return host_commands.Response{Error: "no protection given"}
	}
	requested := req.Access
	change := accesslock.AccessLockChange{Protection: access.Protection{Scope: requested.Scope, Paths: requested.Paths, Except: requested.Except, Addresses: requested.Addresses,
		OwnNetworks: requested.OwnNetworks, Message: requested.Message}, Actor: author.CLI, User: req.HostUser}
	if requested.Password != "" {
		change.Password = &requested.Password
	}
	if _, err := a.SetAccess(ctx, req.Website, change); err != nil {
		return host_commands.Response{Error: err.Error()}
	}
	return host_commands.Response{OK: true, Access: a.accessInfos()}
}

func (a *AccessLockService) lockOff(ctx context.Context, req host_commands.Request) host_commands.Response {
	if _, ok := a.core.Websites().Website(req.Website); !ok && a.Lookup(req.Website) == nil && a.MaintenanceOf(req.Website) == nil {
		return host_commands.Response{Error: errUnknownWebsite.Error()}
	}
	removed, err := a.RemoveAccess(ctx, req.Website, author.CLI, req.HostUser)
	if err != nil {
		return host_commands.Response{Error: err.Error()}
	}
	// The way back in from the host ends the maintenance mode too (FEAT-09):
	// whoever is locked out must not need to know which of the two it was.
	if a.MaintenanceOf(req.Website) != nil {
		if _, err := a.SetMaintenance(ctx, req.Website, false, "", author.CLI, req.HostUser); err != nil {
			return host_commands.Response{Error: err.Error()}
		}
		removed = true
	}
	return host_commands.Response{OK: true, Removed: removed, Access: a.accessInfos()}
}

func (a *AccessLockService) lockStatus(context.Context, host_commands.Request) host_commands.Response {
	return host_commands.Response{OK: true, Access: a.accessInfos()}
}

// accessInfos are the protections and maintenance modes in force, by website.
func (a *AccessLockService) accessInfos() []host_commands.AccessInfo {
	inForce := a.Current()
	infos := make([]host_commands.AccessInfo, 0, len(inForce.Entries))
	for website, stored := range inForce.Entries {
		protection := stored.Protection
		infos = append(infos, host_commands.AccessInfo{Website: website, Scope: protection.Scope, Paths: protection.Paths, Except: protection.Except, Password: protection.Password,
			Addresses: protection.Addresses, OwnNetworks: protection.OwnNetworks})
	}
	for website := range inForce.Maintenance {
		infos = append(infos, host_commands.AccessInfo{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Maintenance: true})
	}
	sort.Slice(infos, func(i, j int) bool {
		if infos[i].Website != infos[j].Website {
			return infos[i].Website < infos[j].Website
		}
		return infos[i].Maintenance && !infos[j].Maintenance
	})
	return infos
}

var _ host_commands.ProvidesHostCommands = (*AccessLockService)(nil)

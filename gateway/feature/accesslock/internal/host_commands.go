package internal

import (
	"context"
	"sort"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// `schild lock on`, `off` and `status` (FEAT-09): the access lock of a website, also when the
// dashboard is not reachable.
var (
	lockOnOperation     = host_commands.Operation[lockOnRequest, lockAnswer]{Op: "access_set", Audit: "lock on"}
	lockOffOperation    = host_commands.Operation[lockOffRequest, lockOffAnswer]{Op: "access_remove", Audit: "lock off"}
	lockStatusOperation = host_commands.Operation[lockStatusRequest, lockAnswer]{Op: "access_list"}
)

type (
	// lockOnRequest is the protection to set. An empty Password keeps the stored one.
	lockOnRequest struct {
		Website     string   `json:"website"`
		Scope       string   `json:"scope"`
		Paths       []string `json:"paths,omitempty"`
		Except      []string `json:"except,omitempty"`
		Password    string   `json:"password,omitempty"`
		Addresses   []string `json:"addresses,omitempty"`
		OwnNetworks bool     `json:"own_networks"`
		Message     string   `json:"message,omitempty"`
	}

	lockOffRequest struct {
		Website string `json:"website"`
	}
	lockOffAnswer struct {
		Removed bool          `json:"removed"` // there was a protection or a maintenance mode
		Locks   []lockInForce `json:"locks"`
	}

	lockStatusRequest struct{}

	// lockAnswer has the protections and maintenance modes in force after the operation.
	lockAnswer struct {
		Locks []lockInForce `json:"locks"`
	}
	lockInForce struct {
		Website     string   `json:"website"`
		Scope       string   `json:"scope"`
		Paths       []string `json:"paths,omitempty"`
		Except      []string `json:"except,omitempty"`
		Password    bool     `json:"password"`
		Addresses   []string `json:"addresses,omitempty"`
		OwnNetworks bool     `json:"own_networks"`
		// Maintenance: this line is the maintenance mode of the website (FEAT-09),
		// not a protection.
		Maintenance bool `json:"maintenance,omitempty"`
	}
)

// HostCommands are `schild lock on`, `off` and `status`. `off` ends a
// maintenance mode too, with an audit entry of its own.
func (a *AccessLockService) HostCommands() []host_commands.Command {
	return []host_commands.Command{
		lockOnOperation.AnsweredBy(a.lockOn),
		lockOffOperation.AnsweredBy(a.lockOff),
		lockStatusOperation.AnsweredBy(a.lockStatus),
	}
}

func (a *AccessLockService) lockOn(ctx context.Context, req lockOnRequest) (lockAnswer, error) {
	caller, _ := host_commands.CallerOf(ctx)
	change := AccessLockChange{Protection: access.Protection{Scope: req.Scope, Paths: req.Paths, Except: req.Except, Addresses: req.Addresses,
		OwnNetworks: req.OwnNetworks, Message: req.Message}, Actor: author.CLI, User: caller.HostUser}
	if req.Password != "" {
		change.Password = &req.Password
	}
	if _, err := a.SetAccess(ctx, req.Website, change); err != nil {
		return lockAnswer{}, err
	}
	return lockAnswer{Locks: a.locksInForce()}, nil
}

func (a *AccessLockService) lockOff(ctx context.Context, req lockOffRequest) (lockOffAnswer, error) {
	if _, ok := a.core.Websites().Website(req.Website); !ok && a.Lookup(req.Website) == nil && a.MaintenanceOf(req.Website) == nil {
		return lockOffAnswer{}, errUnknownWebsite
	}
	caller, _ := host_commands.CallerOf(ctx)
	removed, err := a.RemoveAccess(ctx, req.Website, author.CLI, caller.HostUser)
	if err != nil {
		return lockOffAnswer{}, err
	}
	// The way back in from the host ends the maintenance mode too (FEAT-09):
	// whoever is locked out must not need to know which of the two it was.
	if a.MaintenanceOf(req.Website) != nil {
		if _, err := a.SetMaintenance(ctx, req.Website, false, "", author.CLI, caller.HostUser); err != nil {
			return lockOffAnswer{}, err
		}
		removed = true
	}
	return lockOffAnswer{Removed: removed, Locks: a.locksInForce()}, nil
}

func (a *AccessLockService) lockStatus(context.Context, lockStatusRequest) (lockAnswer, error) {
	return lockAnswer{Locks: a.locksInForce()}, nil
}

// locksInForce are the protections and maintenance modes in force, by website.
func (a *AccessLockService) locksInForce() []lockInForce {
	inForce := a.Current()
	locks := make([]lockInForce, 0, len(inForce.Entries))
	for website, stored := range inForce.Entries {
		protection := stored.Protection
		locks = append(locks, lockInForce{Website: website, Scope: protection.Scope, Paths: protection.Paths, Except: protection.Except, Password: protection.Password,
			Addresses: protection.Addresses, OwnNetworks: protection.OwnNetworks})
	}
	for website := range inForce.Maintenance {
		locks = append(locks, lockInForce{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Maintenance: true})
	}
	sort.Slice(locks, func(i, j int) bool {
		if locks[i].Website != locks[j].Website {
			return locks[i].Website < locks[j].Website
		}
		return locks[i].Maintenance && !locks[j].Maintenance
	})
	return locks
}

var _ host_commands.ProvidesHostCommands = (*AccessLockService)(nil)

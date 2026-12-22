package app

import (
	"context"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// allowlist is the allowlist of the config that runs, nil in a build without
// the module: then no address is an own one.
func (a *App) allowlist() modules.EditsAllowlist {
	l, _, _ := modules.Find[modules.EditsAllowlist](a.core()) // makeModules refuses two
	return l
}

// allowlistedAt returns the test whether an address is an own one of the
// operator at now.
func (a *App) allowlistedAt(now time.Time) func(netip.Addr) bool {
	l := a.allowlist()
	if l == nil {
		return func(netip.Addr) bool { return false }
	}
	return func(ip netip.Addr) bool {
		level, _ := l.Allowed(ip, "", now)
		return level != ""
	}
}

// reloadAllowlist puts entries in force that were changed in schild.db.
func (a *App) reloadAllowlist(ctx context.Context) {
	if l := a.allowlist(); l != nil {
		_ = l.Reload(ctx)
	}
}

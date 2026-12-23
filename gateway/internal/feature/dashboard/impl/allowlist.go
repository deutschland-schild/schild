package impl

import (
	"context"
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

// allowlist is the allowlist of the config that runs, nil in a gateway without
// it: a reload makes the modules anew, so every call asks.
func (s *DashboardService) allowlist() allowlist.EditsAllowlist {
	if s.core.Services == nil {
		return nil
	}
	l, _, _ := modules.Find[allowlist.EditsAllowlist](s.core.Services()) // two are refused with their config
	return l
}

// allowlisted reports whether ip is an own address of the operator.
func (s *DashboardService) allowlisted(ip netip.Addr) bool {
	l := s.allowlist()
	if l == nil {
		return false
	}
	level, _ := l.Allowed(ip, "", s.now())
	return level != ""
}

// reloadAllow puts changed entries of the allowlist in force.
func (s *DashboardService) reloadAllow(ctx context.Context) {
	if l := s.allowlist(); l != nil {
		if err := l.Reload(ctx); err != nil && s.log != nil {
			s.log.Error("reload allowlist", "err", err)
		}
	}
}

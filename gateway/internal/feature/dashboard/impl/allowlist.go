package impl

import (
	"context"
	"net/netip"
)

// allowlisted reports whether ip is an own address of the operator.
func (s *DashboardService) allowlisted(ip netip.Addr) bool {
	l := s.allowlist
	if l == nil {
		return false
	}
	level, _ := l.Allowed(ip, "", s.now())
	return level != ""
}

// reloadAllow puts changed entries of the allowlist in force.
func (s *DashboardService) reloadAllow(ctx context.Context) {
	if l := s.allowlist; l != nil {
		if err := l.Reload(ctx); err != nil && s.log != nil {
			s.log.Error("reload allowlist", "err", err)
		}
	}
}

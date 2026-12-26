package internal

import (
	"context"
	"net/netip"
)

// allowlisted reports whether ip is an own address of the operator.
func (s *DashboardService) allowlisted(ip netip.Addr) bool {
	level := s.allowlist.Lookup(ip, "", s.now()).Level
	return !level.IsZero()
}

// reloadAllow puts changed entries of the allowlist in force.
func (s *DashboardService) reloadAllow(ctx context.Context) {
	if err := s.allowlist.Reload(ctx); err != nil && s.log != nil {
		s.log.Error("reload allowlist", "err", err)
	}
}

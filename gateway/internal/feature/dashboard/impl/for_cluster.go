package impl

import (
	"context"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SharedTables are the accounts of the dashboard, which every gateway of a group has, and
// their sessions.
func (s *DashboardService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{
		{Class: contract.ClassLogins, Name: "users", Taken: s.endSetupCode},
		{Class: contract.ClassLogins, Name: "sessions"},
	}
}

// endSetupCode is called when logins arrived from another gateway: the code of the start
// must not open this one any more.
func (s *DashboardService) endSetupCode(ctx context.Context) {
	if err := s.state.setupCode.ClearWithUsers(ctx); err != nil {
		s.log.Warn("cluster: setup code not cleared after taking logins", "err", err)
	}
}

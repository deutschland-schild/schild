package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/for_cluster"
)

func (s *DashboardService) SharedTables() []cluster.SharedTable { return for_cluster.SharedTables(s) }

// EndSetupCode is called when logins arrived from another gateway: the code of the start
// must not open this one any more.
func (s *DashboardService) EndSetupCode(ctx context.Context) {
	if err := s.state.setupCode.ClearWithUsers(ctx); err != nil {
		s.log.Warn("cluster: setup code not cleared after taking logins", "err", err)
	}
}

var _ cluster.HasSharedTables = (*DashboardService)(nil)

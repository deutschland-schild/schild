package impl

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// ClusterService is the group for one config. It has nothing of its own: the group goes
// on through a reload (ClusterState says why).
type ClusterService struct {
	// dependencies
	state   *ClusterState
	enabled bool // cluster.enabled
}

func NewClusterService(enabled bool, state *ClusterState) *ClusterService {
	return &ClusterService{state: state, enabled: enabled}
}

func (s *ClusterService) Group() group.Group {
	if !s.enabled { // a nil pointer is no nil interface
		return nil
	}
	return s.state
}

// Start and Stop do nothing. The gateway starts and ends the group.
func (s *ClusterService) Start() {}

func (s *ClusterService) Stop() {}

var (
	_ modules.SchildService = (*ClusterService)(nil)
	_ group.HasGroup        = (*ClusterService)(nil)
)

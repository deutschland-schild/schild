package for_hot_path

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

type groupStage struct {
	group cluster.CalledFromHotPath
}

// NewGroupStage keeps the balancer away from this gateway while the group says so.
func NewGroupStage(group cluster.CalledFromHotPath) hot_path.GroupStage {
	return &groupStage{group: group}
}

func (s *groupStage) InService() bool { return s.group.InService() }

func (s *groupStage) Leaving() bool { return s.group.Leaving() }

package impl

import (
	"errors"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// ClusterService is the group for one config. It has nothing of its own: the group goes
// on through a reload (ClusterState says why).
type ClusterService struct {
	// dependencies
	state   *ClusterState
	enabled bool // cluster.enabled

	// state
	started bool

	// connected are the other modules of this config, from Connect.
	connected connectedModules
}

// connectedModules are the modules of one config that the group calls. blocks, counts and
// rules are nil in a build without the module.
type connectedModules struct {
	blocks          group.SharesBlocks
	counts          group.SharesCounts
	routes          group.TakesGroupRoutes
	rules           waf.Rules
	hostReports     servercheck.HostReports
	monitoring      monitoring.Monitoring
	sharedValues    []group.HasSharedValues
	sharedTables    []group.HasSharedTables
	followSharedKey []group.FollowsSharedKey
}

func NewClusterService(enabled bool, state *ClusterState) *ClusterService {
	return &ClusterService{state: state, enabled: enabled}
}

func (s *ClusterService) Connect(others modules.Others) error {
	c := &s.connected
	errs := make([]error, 6)
	c.blocks, errs[0] = modules.FindOrAbsent[group.SharesBlocks](others, nil)
	c.counts, errs[1] = modules.FindOrAbsent[group.SharesCounts](others, nil)
	c.routes, errs[2] = modules.FindOrAbsent(others, group.NoTakerOfGroupRoutes)
	c.rules, errs[3] = modules.FindOrAbsent[waf.Rules](others, nil)
	c.hostReports, errs[4] = modules.FindOrAbsent(others, servercheck.NoHostReports)
	c.monitoring, errs[5] = modules.FindOrAbsent(others, monitoring.NoMonitoring)
	c.sharedValues = modules.All[group.HasSharedValues](others)
	c.sharedTables = modules.All[group.HasSharedTables](others)
	c.followSharedKey = modules.All[group.FollowsSharedKey](others)
	return errors.Join(errs...)
}

func (s *ClusterService) TakeOver() { s.state.connected.Store(&s.connected) }

func (s *ClusterService) Group() group.Group {
	if !s.enabled { // a nil pointer is no nil interface
		return nil
	}
	return s.state
}

func (*ClusterService) StartSlot() modules.StartSlot { return modules.StartSlotCluster }

func (*ClusterService) StopSlot() modules.StopSlot { return modules.StopSlotCluster }

// Start starts the node with the first config. Every other one finds it running.
func (s *ClusterService) Start() {
	if s.enabled {
		s.started = true
		s.state.start()
	}
}

// Stop ends the node with the last config. It also comes for a config that never started:
// Destruct closes the node then.
func (s *ClusterService) Stop() {
	if s.started {
		s.started = false
		s.state.stop()
	}
}

var (
	_ modules.SchildService    = (*ClusterService)(nil)
	_ group.HasGroup           = (*ClusterService)(nil)
	_ modules.ConnectsToOthers = (*ClusterService)(nil)
)

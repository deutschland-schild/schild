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

	// connected are the other modules of this config, from Connect.
	connected connectedModules
}

// connectedModules are the modules of one config that the group calls, nil for each that
// is missing.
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
	c.blocks, _, errs[0] = modules.Find[group.SharesBlocks](others)
	c.counts, _, errs[1] = modules.Find[group.SharesCounts](others)
	c.routes, _, errs[2] = modules.Find[group.TakesGroupRoutes](others)
	c.rules, _, errs[3] = modules.Find[waf.Rules](others)
	c.hostReports, _, errs[4] = modules.Find[servercheck.HostReports](others)
	c.monitoring, _, errs[5] = modules.Find[monitoring.Monitoring](others)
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

// Start and Stop do nothing. The gateway starts and ends the group.
func (s *ClusterService) Start() {}

func (s *ClusterService) Stop() {}

var (
	_ modules.SchildService    = (*ClusterService)(nil)
	_ group.HasGroup           = (*ClusterService)(nil)
	_ modules.ConnectsToOthers = (*ClusterService)(nil)
)

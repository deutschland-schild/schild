package impl

import (
	"context"
	"errors"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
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

// connectedModules are the modules of one config that the group calls.
type connectedModules struct {
	hotPath      hot_path.HotPath
	blocks       group.SharesBlocks
	counts       group.SharesCounts
	routes       group.TakesGroupRoutes
	requests     group.SharesRequests // nil while none are kept
	vitals       []group.AddsVitals
	exchanges    []group.GroupExchange
	sharedValues []group.HasSharedValues
	sharedTables []group.HasSharedTables
	absent       []group.SharesForAbsentModules
	localRules   group.HasLocalRules
	followedKeys []group.FollowedKey
	forgets      []group.ForgetsErasedClients
}

func NewClusterService(enabled bool, state *ClusterState) *ClusterService {
	return &ClusterService{state: state, enabled: enabled}
}

func (s *ClusterService) Connect(others modules.Others) error {
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	eventLog, err := modules.FindOrAbsent(others, events.NoEventLog)
	if err != nil {
		return err
	}
	auditLog, err := modules.FindOrAbsent(others, audit_log.NoAuditLog(found.Database()))
	if err != nil {
		return err
	}
	sharedEntries, err := modules.FindOrAbsent[audit_log.SharesEntries](others, nil)
	if err != nil {
		return err
	}
	if s.state.store == nil { // the same ones through every reload, and the node may run
		s.state.store, s.state.events = found.Database(), eventLog
		s.state.auditLog, s.state.sharedEntries = auditLog, sharedEntries
		s.state.nameInEvents = s.state.identity.NameInEvents(s.state.core.Config().NodeName)
		if s.enabled {
			// From the start: no release on this node goes without its lift for
			// the group (store/outbox.go).
			s.state.store.ShareLifts()
		}
	}
	c := &s.connected
	errs := make([]error, 7)
	c.blocks, errs[0] = modules.FindOrAbsent(others, group.NoSharedBlocks)
	c.counts, errs[1] = modules.FindOrAbsent(others, group.NoSharedCounts)
	c.routes, errs[2] = modules.FindOrAbsent(others, group.NoTakerOfGroupRoutes)
	requests, err := modules.FindOrAbsent(others, group.NoSharedRequests)
	c.requests, errs[3] = requests.SharedRequests(), err
	c.hotPath, errs[5] = modules.FindRequired[hot_path.HotPath](others)
	c.localRules, errs[6] = modules.FindOrAbsent(others, group.NoLocalRules)
	c.vitals = modules.All[group.AddsVitals](others)
	c.exchanges, errs[4] = exchangesOf(modules.All[group.HasGroupExchanges](others))
	c.sharedValues = modules.All[group.HasSharedValues](others)
	c.sharedTables = modules.All[group.HasSharedTables](others)
	c.absent = modules.All[group.SharesForAbsentModules](others)
	c.forgets = modules.All[group.ForgetsErasedClients](others)
	for _, module := range modules.All[group.HasFollowedKeys](others) {
		c.followedKeys = append(c.followedKeys, module.FollowedKeys()...)
	}
	return errors.Join(errs...)
}

// Load opens the node with the first config. A port that is taken refuses the config.
func (s *ClusterService) Load(context.Context) error {
	if !s.enabled || s.state.node != nil {
		return nil
	}
	return s.state.open()
}

func (s *ClusterService) Identity() group.Identity { return s.state.identity }

func (s *ClusterService) Group() group.Group {
	if !s.enabled { // a nil pointer is no nil interface
		return nil
	}
	return s.state
}

// GroupStage says for each request whether this gateway is in service.
func (s *ClusterService) GroupStage() hot_path.GroupStage {
	if !s.enabled {
		return hot_path.NoGroupStage.GroupStage()
	}
	return for_hot_path.NewGroupStage(s.state)
}

// JobsOfGroup are the notes in the records of the group and the node that keeps its locks.
func (s *ClusterService) JobsOfGroup() (group.JobNotes, group.JobLead, bool) {
	if !s.enabled {
		return nil, nil, false
	}
	notes, lead := s.state.node.Jobs()
	return notes, lead, true
}

func (*ClusterService) StartSlot() modules.StartSlot { return modules.StartSlotCluster }

func (*ClusterService) StopSlot() modules.StopSlot { return modules.StopSlotCluster }

// Start starts the node with the first config. Every other one finds it running, and the
// node calls the modules of this config from then on.
func (s *ClusterService) Start() {
	if s.enabled {
		s.started = true
		s.state.connected.Store(&s.connected)
		s.state.start()
	}
}

// LeaveTraffic takes this gateway out of service, and lets it serve on until the balancer had
// time to see it. Caddy then ends idle connections and lets running requests finish within
// cluster.drain.grace_s.
func (s *ClusterService) LeaveTraffic() {
	if s.enabled {
		s.state.Leave()
		s.state.waitForBalancer()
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
	_ modules.SchildService       = (*ClusterService)(nil)
	_ group.HasGroup              = (*ClusterService)(nil)
	_ modules.ConnectsToOthers    = (*ClusterService)(nil)
	_ modules.LoadsStoredState    = (*ClusterService)(nil)
	_ modules.LeavesTraffic       = (*ClusterService)(nil)
	_ host_commands.HasCommands   = (*ClusterService)(nil)
	_ group.HasJobsOfGroup        = (*ClusterService)(nil)
	_ hot_path.ProvidesGroupStage = (*ClusterService)(nil)
)

package internal

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	group "github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// ClusterService is the group for one config. It has nothing of its own: the group goes
// on through a reload (ClusterState says why).
type ClusterService struct {
	// dependencies
	state         *ClusterState
	enabled       bool // the block cluster
	shutdownDelay time.Duration

	// state
	started bool

	// connected are the other modules of this config, from Connect.
	connected connectedModules
}

// connectedModules are the modules of one config that the group calls.
type connectedModules struct {
	hotPath      hot_path.HotPath
	blocks       group.SharedBlocks
	counts       group.SharedCounts
	routes       group.TakesGroupRoutes
	requests     group.SharedRequests // nil while none are kept
	vitals       []group.AddsVitals
	exchanges    []group.GroupExchange
	sharedValues []group.ProvidesSharedValues
	sharedTables []group.ProvidesSharedTables
	localRules   group.ProvidesLocalRulesText
	followedKeys []group.FollowedKey
	forgets      []group.ForgetsErasedClients
}

func NewClusterService(settings config.ClusterConfig, state *ClusterState) *ClusterService {
	return &ClusterService{state: state, enabled: settings.Enabled, shutdownDelay: time.Duration(settings.ShutdownDelay)}
}

func (s *ClusterService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	eventLog, err := builtModules.FindOrAbsent(events.NoEventLog)
	if err != nil {
		return err
	}
	auditLog, err := builtModules.FindOrAbsent(audit_log.NoAuditLog(found.Database()))
	if err != nil {
		return err
	}
	sharedEntries, err := builtModules.FindOrAbsent[audit_log.SharedEntries](nil)
	if err != nil {
		return err
	}
	if s.state.store == nil { // the same ones through every reload, and the node may run
		s.state.store, s.state.events = found.Database(), eventLog
		s.state.auditLog, s.state.sharedEntries = auditLog, sharedEntries
		s.state.nameInEvents = s.state.identity.NameInEvents(s.state.core.NodeName)
		if s.enabled {
			// From the start: no release on this node goes without its lift for
			// the group (store/outbox.go).
			s.state.store.ShareLifts()
		}
	}
	c := &s.connected
	errs := make([]error, 7)
	c.blocks, errs[0] = builtModules.FindOrAbsent(group.NoSharedBlocks)
	c.counts, errs[1] = builtModules.FindOrAbsent(group.NoSharedCounts)
	c.routes, errs[2] = builtModules.FindOrAbsent(group.NoTakerOfGroupRoutes)
	requests, err := builtModules.FindOrAbsent(group.NoSharedRequests)
	c.requests, errs[3] = requests.SharedRequests(), err
	c.hotPath, errs[5] = builtModules.FindRequired[hot_path.HotPath]()
	c.localRules, errs[6] = builtModules.FindOrAbsent(group.NoLocalRules)
	c.vitals = builtModules.FindAll[group.AddsVitals]()
	c.exchanges, errs[4] = exchangesOf(builtModules.FindAll[group.ProvidesGroupExchanges]())
	c.sharedValues = builtModules.FindAll[group.ProvidesSharedValues]()
	c.sharedTables = builtModules.FindAll[group.ProvidesSharedTables]()
	c.forgets = builtModules.FindAll[group.ForgetsErasedClients]()
	for _, module := range builtModules.FindAll[group.ProvidesFollowedKeys]() {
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
// time to see it (shutdown_delay). Caddy then ends idle connections and lets running requests
// finish within its grace_period.
func (s *ClusterService) LeaveTraffic() {
	if s.enabled {
		s.state.Leave()
		s.state.waitForBalancer(s.shutdownDelay)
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
	_ modules.SchildService              = (*ClusterService)(nil)
	_ group.Cluster                      = (*ClusterService)(nil)
	_ modules.ConnectsToOthers           = (*ClusterService)(nil)
	_ modules.LoadsStoredState           = (*ClusterService)(nil)
	_ modules.LeavesTraffic              = (*ClusterService)(nil)
	_ host_commands.ProvidesHostCommands = (*ClusterService)(nil)
	_ group.ProvidesJobsOfGroup          = (*ClusterService)(nil)
	_ group.CalledFromHotPath            = (*ClusterService)(nil)
	_ group.ValuesInCluster              = (*ClusterService)(nil)
)

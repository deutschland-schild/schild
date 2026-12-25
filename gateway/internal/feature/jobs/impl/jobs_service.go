package impl

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
)

// JobsService has the jobs of the modules of one config done:
//
//   - Connect collects them
//   - Start puts them in the place of those of the config before
//   - Stop ends their loops with the last config
type JobsService struct {
	*JobsState

	// instantiated, in Connect
	ofConfig map[string]jobs.GroupJob // by name
	group    cluster.ProvidesJobsOfGroup

	// state
	started bool
}

func NewJobsService(state *JobsState) *JobsService { return &JobsService{JobsState: state} }

func (s *JobsService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	if s.localNotes.store == nil { // the same database through every reload, and a job may run
		s.localNotes.store = found.Database()
	}
	s.ofConfig = map[string]jobs.GroupJob{}
	for _, m := range builtModules.FindAll[jobs.ProvidesGroupJobs]() {
		for _, job := range m.GroupJobs() {
			s.ofConfig[job.Name] = job
		}
	}
	s.group, err = builtModules.FindOrAbsent(cluster.NoJobsOfGroup)
	return err
}

// StartSlot is after the one of the group, which keeps the notes and the lock.
func (*JobsService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

// StopSlot is before the one of the group, and before the last events are written: a run may
// write some.
func (*JobsService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (s *JobsService) Start() {
	s.started = true
	s.start(s.ofConfig, s.group)
}

// Stop also comes for a config that never started: it must not count that one.
func (s *JobsService) Stop() {
	if s.started {
		s.started = false
		s.stop()
	}
}

var (
	_ modules.SchildService    = (*JobsService)(nil)
	_ modules.ConnectsToOthers = (*JobsService)(nil)
)

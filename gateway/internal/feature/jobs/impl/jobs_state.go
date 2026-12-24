package impl

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// JobsState has a loop for each job. The loops outlive a reload, so that a run goes on that
// it finds in the middle, and nobody else begins the same one.
type JobsState struct {
	// dependencies
	log *slog.Logger

	// instantiated
	localNotes *localNotes

	// state
	jobsInForce atomic.Pointer[map[string]jobs.GroupJob] // by name, of the config that runs

	lifecycleLock  sync.Mutex // for all fields below
	startedConfigs int
	loops          background_loops.BackgroundLoops
	endLoops       context.CancelFunc
	background     context.Context
	hasLoop        map[string]bool // by name of the job
}

// now and lookEvery are the clock and the pace of the loops (variables for tests).
var (
	now       func() time.Time
	lookEvery time.Duration
)

// lastStopWait is how long the last Stop waits for a run that ends.
const lastStopWait = 5 * time.Second

func NewJobsState(c modules.SchildCore) *JobsState {
	return &JobsState{log: c.Log, localNotes: &localNotes{store: c.Store, log: c.Log}, loops: background_loops.BackgroundLoops{Log: c.Log}}
}

// Destruct has nothing to do: the last stop ended the loops.
func (*JobsState) Destruct() error { return nil }

// start puts the jobs of a config in force. A job of the config before that is not in it is
// never due any more.
func (s *JobsState) start(ofConfig map[string]jobs.GroupJob, group cluster.HasJobsOfGroup) {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	s.jobsInForce.Store(&ofConfig)
	if s.startedConfigs++; s.startedConfigs == 1 {
		s.background, s.endLoops = context.WithCancel(context.Background())
		s.hasLoop = map[string]bool{}
	}
	for name := range ofConfig {
		if s.hasLoop[name] {
			continue
		}
		s.hasLoop[name] = true
		s.oncePerPeriod(s.background, group, jobs.GroupJob{Name: name,
			Schedule: func() jobs.Schedule {
				if job, ok := s.inForce(name); ok {
					return job.Schedule()
				}
				return jobs.Schedule{}
			},
			Run: func(ctx context.Context, run *jobs.Run) error {
				if job, ok := s.inForce(name); ok {
					return job.Run(ctx, run)
				}
				return context.Canceled // the reload took it away since the look
			}})
	}
}

func (s *JobsState) inForce(name string) (job jobs.GroupJob, ok bool) {
	job, ok = (*s.jobsInForce.Load())[name]
	return job, ok
}

// oncePerPeriod runs job until ctx ends: on a single gateway once for that gateway, on a
// node of a group once for the group.
func (s *JobsState) oncePerPeriod(ctx context.Context, group cluster.HasJobsOfGroup, job jobs.GroupJob) {
	var notes cluster.JobNotes = s.localNotes
	var lead cluster.JobLead = alone{}
	if ofGroup, leadOfGroup, inGroup := group.JobsOfGroup(); inGroup {
		notes, lead = ofGroup, leadOfGroup
	}
	task := Task{GroupJob: job, Now: now, Look: lookEvery, Log: s.log}
	s.loops.Start(ctx, "job-"+job.Name, func(ctx context.Context) { Loop(ctx, notes, lead, task) })
}

// stop ends the loops with the last config that started.
func (s *JobsState) stop() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs--; s.startedConfigs > 0 {
		return
	}
	s.endLoops()
	if left := s.loops.Wait(lastStopWait); left != nil {
		s.log.Warn("jobs: a run does not end, the gateway goes on without it", "loops", left)
	}
}

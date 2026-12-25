package impl

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
)

// OncePerPeriod is oncePerPeriod, for a job that no module has.
func (s *JobsState) OncePerPeriod(ctx context.Context, group cluster.ProvidesJobsOfGroup, job jobs.GroupJob) {
	s.oncePerPeriod(ctx, group, job)
}

// SetClock gives the jobs started from now on another clock and pace,
// and returns how to undo it.
func SetClock(clock func() time.Time, look time.Duration) (undo func()) {
	oldNow, oldLook := now, lookEvery
	now, lookEvery = clock, look
	return func() { now, lookEvery = oldNow, oldLook }
}

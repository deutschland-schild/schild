// Package jobstest is what the tests of others need of the jobs of a group (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package jobstest

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/jobs/internal"
)

// JobTask is a job with the clock it runs by.
type JobTask = internal.Task

// RunJobLoop runs task whenever it is due and this process leads, until ctx ends.
func RunJobLoop(ctx context.Context, notes cluster.JobNotes, lead cluster.JobLead, task JobTask) {
	internal.Loop(ctx, notes, lead, task)
}

// MinJobGrace is the shortest time a job may be late.
const MinJobGrace = internal.MinGrace

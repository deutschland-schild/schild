package cluster

import (
	"context"
	"time"
)

// ProvidesJobsOfGroup is the service of the module, for work that one gateway does for its whole
// group. It knows no job: it keeps notes and says who may work.
type ProvidesJobsOfGroup interface {
	// JobsOfGroup returns where the group keeps the notes and who may run a job. inGroup is
	// false for a gateway that runs alone. The node of the group has started before.
	JobsOfGroup() (notes JobNotes, lead JobLead, inGroup bool)
}

// NoJobsOfGroup is a gateway without a group. It stands for the module in a build without it.
var NoJobsOfGroup ProvidesJobsOfGroup = noJobsOfGroup{}

type noJobsOfGroup struct{}

func (noJobsOfGroup) JobsOfGroup() (JobNotes, JobLead, bool) { return nil, nil, false }

// JobNotes keeps what was done: a time under an id. In a group these are records every node
// holds (class jobs).
type JobNotes interface {
	// Get returns the note under id; ok false: none.
	Get(id string) (at time.Time, ok bool)
	// Put writes the note; expires zero: it is kept.
	Put(id string, at time.Time, expires time.Time) error
}

// JobLead says whether this process may run jobs now, and serialises a run
// against the others that may.
type JobLead interface {
	// Leads reports whether this process is the one that runs jobs.
	Leads() bool
	// Lock and Unlock hold the run of a job against every other process.
	Lock(ctx context.Context, name string) error
	Unlock(ctx context.Context, name string)
	// Settle is how long Leads has to hold without a break before a run.
	Settle() time.Duration
}

var _ ProvidesJobsOfGroup = noJobsOfGroup{}

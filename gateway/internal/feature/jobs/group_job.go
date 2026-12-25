package jobs

import (
	"context"
	"time"
)

// ProvidesGroupJobs is a module with work that is done once per period: by one
// gateway for its whole group, or by a gateway that has no group for itself.
type ProvidesGroupJobs interface {
	GroupJobs() []GroupJob
}

// GroupJob is such work. A reload makes the modules anew, so each look and each
// run asks the module that runs then.
type GroupJob struct {
	// Name is the same on every gateway: 1 to 40 of a-z, 0-9, "_", "-".
	Name string
	// Schedule says when the job is due. It is asked once a second, so a time of day
	// changed in the dashboard holds at once.
	Schedule func() Schedule
	// Run does the work of one period. It may be called again for the same
	// period after a failure or a takeover: it asks run.Done before each
	// item and calls run.Note after it. An error leaves the period
	// unfinished; it is taken up again after the grace time.
	Run func(ctx context.Context, run *Run) error
}

// Schedule says when a task is due. Either Every is set (an interval since
// the period before), or Daily (a time of day, on every day or on one day
// of the week, in a named time zone). The zero Schedule is never due: a
// task that is switched off.
type Schedule struct {
	// Every: the task is due when this long has passed since the period
	// before, and at once when it never ran.
	Every time.Duration

	// Daily: the task is due at Hour:Minute local time of Zone.
	Daily        bool
	Hour, Minute int
	// Weekday limits Daily to one day of the week; nil: every day.
	Weekday *time.Weekday
	// Zone is an IANA name ("Europe/Berlin"); "": UTC.
	Zone string

	// MaxLate bounds how late a Daily period may still start or go on
	// (no node was up, or the run before failed); 0: until the next
	// occurrence. A period that is older is left out, never made up.
	MaxLate time.Duration
	// Grace is how long a run may be silent before it counts as broken off
	// and is taken up again (by this node after a failure, by the next
	// keeper after a takeover); 0: two minutes. Bounded to 5 seconds and
	// one hour.
	Grace time.Duration
}

// Run is one run of a job for one period.
type Run struct {
	// Period is the instant the period was due (UTC, whole seconds). The
	// same for every run of the period, on every node.
	Period time.Time
	// Resumed: the period was started before and not finished.
	Resumed bool
	// Done reports whether item was noted as done for this period, by this
	// run or by a run before it, on whichever node.
	Done func(item string) bool
	// Note records that item is done for this period. Call it after the item's
	// work succeeded: between the work and the note the run may break off, and
	// then the item is done once more (at least once, not exactly once). A run
	// notes at most 256 items.
	Note func(item string) error
}

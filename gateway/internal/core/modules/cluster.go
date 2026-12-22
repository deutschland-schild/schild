package modules

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
)

// What the group of gateways (ADR-0010) and the modules that share a value or
// a job with it know of each other.

// HasSharedValues is a module with values the gateways of a group share.
type HasSharedValues interface {
	SharedValues() []SharedValue
}

// SharedValue is a JSON object in schild.db that every gateway of a group
// has. The group sees a change of it by itself; the module does not tell it.
type SharedValue struct {
	// Key is the key of the value in schild.db.
	Key string
	// Depth is how deep the object is cut into entries. Two gateways that
	// change different entries both keep their change. With 2, in
	// {"entries": {"shop.example": {…}}} each website is one entry.
	Depth int
	// Take stores value and makes it effective. old is what schild.db held
	// when the group put value together: Take stores with store.Swap, so that a
	// change made here meanwhile is not lost.
	Take func(ctx context.Context, old, value []byte) error
	// OnceForGroup: every gateway makes this value at its first start, and a
	// group needs a single one, such as the keys behind a cookie. One gateway
	// hands its own over, the others wait for it and take it. What lies below
	// "entries", the settings by website, does not wait. Only one value of a
	// build can be of this kind.
	OnceForGroup bool
}

// HasGroupJobs is a module with work that is done once per period: by one
// gateway for its whole group, or by a gateway that has no group for itself.
type HasGroupJobs interface {
	GroupJobs() []GroupJob
}

// GroupJob is such work. A reload makes the modules anew, so each look and each
// run asks the module that runs then.
type GroupJob struct {
	// Name is the same on every gateway (jobs.ValidName).
	Name string
	// Schedule says when the job is due. It is asked once a second.
	Schedule func() jobs.Schedule
	// Run does the work of one period. After an error it is called again
	// (jobs.Task).
	Run func(ctx context.Context, run *jobs.Run) error
}

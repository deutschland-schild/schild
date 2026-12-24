package core

import (
	"context"
	"time"

	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
)

// OncePerPeriod is oncePerPeriod (jobs.go).
func (gw *Gateway) OncePerPeriod(ctx context.Context, name string, schedule func() jobs.Schedule, run func(context.Context, *jobs.Run) error) {
	gw.oncePerPeriod(ctx, name, schedule, run)
}

// SetJobsClock gives the tasks started from now on another clock and pace,
// and returns how to undo it.
func SetJobsClock(now func() time.Time, look time.Duration) (undo func()) {
	oldNow, oldLook := jobsNow, jobsLook
	jobsNow, jobsLook = now, look
	return func() { jobsNow, jobsLook = oldNow, oldLook }
}

// SetHumanCheckKeysLook changes how often the age of the browser check's
// keys is looked at, and returns how to undo it. A non-positive duration
// pauses the periodic check until restored or changed to a positive value.
func SetHumanCheckKeysLook(d time.Duration) (undo func()) {
	v := int64(d)
	if d <= 0 {
		v = -1
	}
	old := humancheck.KeysLookNS.Swap(v)
	return func() { humancheck.KeysLookNS.Store(old) }
}

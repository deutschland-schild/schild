package internal

import (
	"time"

	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// capScheduler decides when a size-cap pass is due (storage.CheckDue): at
// the first call, every storage.CheckIntervalS seconds, and as soon as the
// writers wrote a tenth of the cap since the last pass.
type capScheduler struct {
	s        *store.Store
	last     time.Time
	lastSeen int64
	started  bool
}

// newCapScheduler returns a scheduler for s.
func newCapScheduler(s *store.Store) *capScheduler { return &capScheduler{s: s} }

// Due reports whether a pass is due at now.
func (c *capScheduler) Due(now time.Time, maxSizeMB int) bool {
	if !c.started {
		return true
	}
	return storage.CheckDue(int64(maxSizeMB), c.s.Written()-c.lastSeen, int64(now.Sub(c.last)/time.Second))
}

// Full reports whether the timer part is due (first call or
// storage.CheckIntervalS since the last pass): the caller then runs the
// whole retention, not only the size cap.
func (c *capScheduler) Full(now time.Time) bool {
	return !c.started || int64(now.Sub(c.last)/time.Second) >= storage.CheckIntervalS
}

// Ran notes a pass that started at now (call it before the pass, so bytes
// written during the pass count towards the next one).
func (c *capScheduler) Ran(now time.Time) {
	c.started, c.last, c.lastSeen = true, now, c.s.Written()
}

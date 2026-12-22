package bots

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// BotsState is what the gateway learned over the network. It outlives a reload:
// without it a real search engine would count as unverified until schild has
// asked again. It is in memory only.
type BotsState struct {
	ranges atomic.Pointer[rangeState] // of the build, or fetched since
	names  *fcrdns                    // confirmed names of addresses
	robots atomic.Pointer[map[string]*robotsSite]

	fetchRanges, fetchRobots schedule
}

// NewLearned knows nothing yet. now is the clock of the engine.
func NewBotsState(now func() time.Time) *BotsState {
	if now == nil {
		now = time.Now
	}
	l := &BotsState{names: newFCrDNS(now)}
	// Not while the gateway starts.
	first := time.Now().Add(time.Minute)
	l.fetchRanges.next, l.fetchRobots.next = first, first
	return l
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*BotsState) Destruct() error { return nil }

// schedule is when a job is due next. The instances of two configs share it, so
// a reload neither repeats the job nor puts it off, and only one of them does it
// at a time.
type schedule struct {
	mu   sync.Mutex // held while the job runs
	next time.Time
}

// run does the job whenever it is due, until ctx ends.
func (s *schedule) run(ctx context.Context, every time.Duration, job func(context.Context)) {
	for {
		s.mu.Lock()
		wait := time.Until(s.next)
		s.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		s.mu.Lock()
		if ctx.Err() == nil && !time.Now().Before(s.next) {
			job(ctx)
			if ctx.Err() == nil { // else the next instance does it
				s.next = time.Now().Add(every)
			}
		}
		s.mu.Unlock()
	}
}

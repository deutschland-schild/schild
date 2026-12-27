package internal

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Now is the clock for the age of address ranges and confirmed names. Tests of whole gateways
// stop it (botstest.StopClockAtShippedRanges).
var Now = time.Now

// BotsState is what the gateway learned over the network. It outlives a reload:
// without it a real search engine would count as unverified until schild has
// asked again. It is in memory only.
type BotsState struct {
	ranges atomic.Pointer[addressRanges] // of the build, or fetched since
	names  *reverseDNSVerifier           // confirmed names of addresses
	robots atomic.Pointer[map[string]*websiteRobots]

	fetchRanges, fetchRobots sharedSchedule
}

// sharedSchedule is when a job is due next. The services of two configs share it, so a
// reload neither repeats the job nor puts it off, and only one of them does it at a time.
type sharedSchedule struct {
	jobLock sync.Mutex // held while the job runs
	next    time.Time
}

// NewBotsState knows nothing yet. now is the clock for the age of the names, nil for time.Now.
func NewBotsState(now func() time.Time) *BotsState {
	if now == nil {
		now = time.Now
	}
	state := &BotsState{names: newReverseDNSVerifier(now)}
	// Not while the gateway starts.
	firstFetch := time.Now().Add(time.Minute)
	state.fetchRanges.next, state.fetchRobots.next = firstFetch, firstFetch
	return state
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*BotsState) Destruct() error { return nil }

// run does the job whenever it is due, until ctx ends.
func (s *sharedSchedule) run(ctx context.Context, every time.Duration, job func(context.Context)) {
	for {
		s.jobLock.Lock()
		wait := time.Until(s.next)
		s.jobLock.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		s.jobLock.Lock()
		if ctx.Err() == nil && !time.Now().Before(s.next) {
			job(ctx)
			if ctx.Err() == nil { // otherwise the service of the next config does it
				s.next = time.Now().Add(every)
			}
		}
		s.jobLock.Unlock()
	}
}

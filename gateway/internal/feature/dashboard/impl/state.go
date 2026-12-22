package impl

import (
	"sync"
	"time"
)

// DashboardState is what a reload must not lose: the attempts to log in, the
// password checks that run, and since when each reason of the overview holds.
// During a reload two configs work on it. The sessions lie in schild.db.
type DashboardState struct {
	mu           sync.Mutex
	reasonsSince map[string]time.Time
	// loginFails holds the password and setup code attempts per key (see
	// attempt): failed ones and the ones still being checked.
	loginFails map[string][]time.Time
	// hashes bounds the password checks running at once (maxHashes).
	hashes chan struct{}
}

// NewDashboardState returns the state of a gateway that starts.
func NewDashboardState() *DashboardState {
	return &DashboardState{reasonsSince: map[string]time.Time{}, loginFails: map[string][]time.Time{}, hashes: make(chan struct{}, maxHashes)}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*DashboardState) Destruct() error { return nil }

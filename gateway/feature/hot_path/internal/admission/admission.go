// Package admission bounds what the gateway takes on at once: the requests, the bodies and the
// memory they keep.
package admission

import (
	"sync"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/bodylimit"
)

// Admission counts the bodies being read, the held bytes of the gateway, the waiting bytes of
// bodies that wait for the backend, and the requests that wait for it. A gateway has one.
type Admission struct {
	mu           sync.Mutex
	clients      map[string]int
	networks     map[string]int
	inFlight     int
	largeBodies  int
	held         atomic.Int64
	waitClients  map[string]int64
	waitNetworks map[string]int64
	waiting      int64
	reqClients   map[string]int
	reqNetworks  map[string]int
	requests     int
	pressure     atomic.Int32 // bodylimit.Pressure, from the memory watch of the app
}

// Counts is what the gateway has taken on at one moment.
type Counts struct {
	Requests, BodiesBeingRead, LargeBodiesBeingRead int
	HeldBytes, WaitingBytes                         int64
	// Entries are the clients and networks something is counted for.
	Entries int
}

// Counts are those of now.
func (l *Admission) Counts() Counts {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Counts{
		Requests: l.requests, BodiesBeingRead: l.inFlight, LargeBodiesBeingRead: l.largeBodies,
		HeldBytes: l.held.Load(), WaitingBytes: l.waiting,
		Entries: len(l.clients) + len(l.networks) + len(l.waitClients) + len(l.waitNetworks) + len(l.reqClients) + len(l.reqNetworks),
	}
}

// SetMemoryPressure sets the level of bodylimit.Pressure for the admissions
// that follow.
func (l *Admission) SetMemoryPressure(level int) { l.pressure.Store(int32(level)) }

// WithBodyDefaults fills unset body limits.
func WithBodyDefaults(l bodylimit.Limits) bodylimit.Limits {
	if l.MaxPerClient <= 0 {
		l.MaxPerClient = bodylimit.DefaultMaxPerClient
	}
	if l.MaxPerNetwork <= 0 {
		l.MaxPerNetwork = bodylimit.DefaultMaxPerNetwork
	}
	if l.MaxInFlight <= 0 {
		l.MaxInFlight = bodylimit.InFlightLimit(0, 0)
	}
	if l.MaxInFlightBytes <= 0 {
		l.MaxInFlightBytes = bodylimit.DefaultMaxInFlightBytes
	}
	if l.MaxWaitingBytesPerClient <= 0 {
		l.MaxWaitingBytesPerClient = bodylimit.DefaultMaxWaitingBytesPerClient
	}
	if l.MaxWaitingBytesPerNetwork <= 0 {
		l.MaxWaitingBytesPerNetwork = bodylimit.DefaultMaxWaitingBytesPerNetwork
	}
	if l.MaxWaitingBytes <= 0 {
		l.MaxWaitingBytes = bodylimit.WaitingLimit(0, 0)
	}
	if l.MaxLargeInFlight <= 0 {
		l.MaxLargeInFlight = bodylimit.LargeInFlightLimit(0, 0)
	}
	return l
}

// WithRequestDefaults fills unset limits of waiting requests.
func WithRequestDefaults(l bodylimit.RequestLimits) bodylimit.RequestLimits {
	if l.MaxPerClient <= 0 {
		l.MaxPerClient = bodylimit.DefaultMaxWaitingPerClient
	}
	if l.MaxPerNetwork <= 0 {
		l.MaxPerNetwork = bodylimit.DefaultMaxWaitingPerNetwork
	}
	if l.Max <= 0 {
		l.Max = bodylimit.RequestLimit(0, 0)
	}
	return l
}

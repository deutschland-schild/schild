package internal

import (
	"net/netip"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// ReleasedClientsState are the exceptions in force. They let one client past the sources that blocked an incident
// (unblock in the dashboard). A client is an IPv4 address or an IPv6 /64, as
// for incidents and blocks: an incident folds the requests of a whole /64, so
// its unblock frees that /64, not the one address of its first request
// (FEAT-02). They outlive a reload.
type ReleasedClientsState struct {
	mu sync.RWMutex
	m  map[netip.Addr][]exception
	// loaded: ReleasedClientsService.Load has read schild.db.
	loaded bool
}

type exception struct {
	sources []decisions.Source
	until   time.Time
}

// clientKey is the client of an address: IPv4 as it is, IPv6 as its /64.
func clientKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return ip
}

// NewReleasedClientsState returns an empty set.
func NewReleasedClientsState() *ReleasedClientsState {
	return &ReleasedClientsState{m: map[netip.Addr][]exception{}}
}

// Add stores an exception.
func (e *ReleasedClientsState) Add(ip netip.Addr, sources []decisions.Source, until time.Time) {
	k := clientKey(ip)
	e.mu.Lock()
	e.m[k] = append(e.m[k], exception{sources: sources, until: until})
	e.mu.Unlock()
}

// ReplaceExceptions takes xs in place of all others.
func (e *ReleasedClientsState) ReplaceExceptions(xs []store.Exception) {
	m := map[netip.Addr][]exception{}
	for _, x := range xs {
		a, err := netip.ParseAddr(x.IP)
		if err != nil {
			continue
		}
		k := clientKey(a)
		m[k] = append(m[k], exception{sources: x.Sources, until: x.Expires})
	}
	e.mu.Lock()
	e.m = m
	e.mu.Unlock()
}

// Running reports whether any exception of ip runs at now: the operator
// released this client (FEAT-13, G6).
func (e *ReleasedClientsState) Running(ip netip.Addr, now time.Time) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, x := range e.m[clientKey(ip)] {
		if !now.After(x.until) {
			return true
		}
	}
	return false
}

// Any reports whether the set holds an exception at all, also one that is
// over: a caller that looks at many clients skips them all when it is empty.
func (e *ReleasedClientsState) Any() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.m) > 0
}

// Has reports whether source is excepted for ip at now.
func (e *ReleasedClientsState) Has(ip netip.Addr, source decisions.Source, now time.Time) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, x := range e.m[clientKey(ip)] {
		if now.After(x.until) {
			continue
		}
		for _, s := range x.sources {
			if s == source {
				return true
			}
		}
	}
	return false
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*ReleasedClientsState) Destruct() error { return nil }

var _ released_clients.ReleasedClients = (*ReleasedClientsState)(nil)

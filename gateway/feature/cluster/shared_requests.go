package cluster

import (
	"context"
	"net/netip"
	"time"
)

// ProvidesSharedRequests is the module that keeps the single requests. Every gateway of a group
// keeps those of all.
type ProvidesSharedRequests interface {
	// SharedRequests is nil while no requests are kept. It is the same through every reload.
	SharedRequests() SharedRequests
}

// NoSharedRequests keeps none. It stands for the module in a build without it.
var NoSharedRequests ProvidesSharedRequests = noSharedRequests{}

type noSharedRequests struct{}

func (noSharedRequests) SharedRequests() SharedRequests { return nil }

// SharedRequests are the single requests of this gateway. It numbers those it serves, and
// the others ask for what came after the last one they have.
//
// Only the module reads what is in a request. The group takes them as bytes, in one of two
// forms: a JSON array, or the compact one of contracts/cluster.md, section 9.
type SharedRequests interface {
	// NumberRequests starts the numbers, and keeps the newest max requests in memory for the
	// others.
	NumberRequests(max, maxBytes int)
	// NextNumber is what the next request gets. NumbersEpoch names the run of numbers: with
	// another one they begin anew.
	NextNumber() uint64
	NumbersEpoch() string
	RequestsAfter(number uint64, limit, maxBytes int, compact bool) (ServedRequests, error)

	// ReadRequests reads what another gateway answered, at most max of them. It stores
	// nothing yet. An error: nothing of the answer can be used.
	ReadRequests(rows []byte, compact bool, max int) (ReceivedRequests, error)
	// StorageBehind: so many wait for the disk that a full answer might not fit.
	StorageBehind() bool
}

// ServedRequests are requests this gateway served.
type ServedRequests struct {
	Rows  []byte
	Count int
	// First is the lowest number that can still be had, Next the number to ask with next.
	First, Next uint64
}

// ReceivedRequests are requests another gateway served.
type ReceivedRequests interface {
	Len() int
	// Store stores them in order and waits while the disk is behind, until ctx ends. It
	// leaves out what is too old, breaks a bound, or is of a client erased since.
	//
	// after is the number this gateway asked with, next the one of the answer. cursor is the
	// number to ask with next. complete false: ctx ended before the last one was stored.
	Store(ctx context.Context, after, next uint64, erasedAt func(client netip.Addr) (at time.Time, erased bool)) (stored int, cursor uint64, complete bool)
}

var _ ProvidesSharedRequests = noSharedRequests{}

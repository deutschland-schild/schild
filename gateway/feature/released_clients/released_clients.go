package released_clients

import (
	"context"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
)

// ReleasedClients are the clients the operator released for a time.
type ReleasedClients interface {
	// Has: client is released from source at now.
	Has(client netip.Addr, source decisions.Source, now time.Time) bool
	// Any reports whether there is an exception at all, also one that is over: a caller that
	// looks at many clients skips them all when there is none.
	Any() bool
	// Running: client is released from at least one source at now.
	Running(client netip.Addr, now time.Time) bool
}

// EditsReleasedClients are the released clients for those who change them in schild.db.
type EditsReleasedClients interface {
	ReleasedClients
	// Add puts an exception in force that the caller has stored.
	Add(client netip.Addr, sources []decisions.Source, until time.Time)
	// Reload puts the exceptions in schild.db in force, and no others.
	Reload(ctx context.Context) error
}

// NoReleasedClients has none and takes none. It stands for the module in a build without it,
// also for who asks for ReleasedClients only.
var NoReleasedClients EditsReleasedClients = noReleasedClients{}

type noReleasedClients struct{}

func (noReleasedClients) Has(netip.Addr, decisions.Source, time.Time) bool { return false }

func (noReleasedClients) Any() bool { return false }

func (noReleasedClients) Running(netip.Addr, time.Time) bool { return false }

func (noReleasedClients) Add(netip.Addr, []decisions.Source, time.Time) {}

func (noReleasedClients) Reload(context.Context) error { return nil }

var _ EditsReleasedClients = noReleasedClients{}

// Package reqring is what the others know of the request ring (contracts v0.5,
// FEAT-11, FEAT-07): the single requests of the last hours or days, for the
// drill-down, the combined filters, the "Kontext" around an incident and the bot
// overview. The module schild.monitoring keeps them (modules.Monitoring).
//
// The gateways of a group exchange requests, so the form on the wire belongs to
// the contract as well (wire.go).
package reqring

import (
	"context"
	"net/netip"
	"time"

	cr "github.com/deutschland-schild/schild/contract/requests"
)

// Requests reads the ring, one query at a time: the next one waits a moment and
// fails with ErrBusy. An *ErrInvalid names the parameter that is wrong.
type Requests interface {
	Query(ctx context.Context, p QueryParams, now time.Time) (cr.Page, error)
	// Context returns the requests of a visitor around the event eventID, written
	// at t.
	Context(ctx context.Context, eventID string, t, now time.Time) (cr.Context, error)
	// Alerts sums up the requests with a WAF alert by page, rule and visitor.
	Alerts(ctx context.Context, site string, from, to time.Time) (*AlertStats, error)
	BotOverview(ctx context.Context, dir BotDirectory, site string, from, to time.Time) (cr.BotOverview, error)
	// ByIP returns the newest requests of an address. ForgetIP erases it from
	// every one, on disk too, and returns how many there were.
	ByIP(ctx context.Context, ip netip.Addr, limit int, now time.Time) ([]cr.Record, error)
	ForgetIP(ctx context.Context, ip netip.Addr) (int, error)

	// Window is the span the ring answers for at now, Oldest the first request it
	// holds, zero for none.
	Window(now time.Time) (from, to time.Time)
	Oldest() time.Time
}

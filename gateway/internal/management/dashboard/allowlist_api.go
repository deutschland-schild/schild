package dashboard

import (
	"errors"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// The allowlist of the gateway is reached through this consumer-side
// interface: the dashboard names what it reads, internal/app wires the
// allowlist (internal/feature/allowlist) in.

// AllowAPI is the part of the allowlist the dashboard reads.
type AllowAPI interface {
	Match(ip netip.Addr, now time.Time) (level string, entry *AllowEntry)
	Entries() []*AllowEntry
}

// AllowEntry is one compiled allowlist entry as the dashboard reads it.
type AllowEntry struct {
	store.AllowEntry
	Resolved []netip.Addr
	Until    time.Time
}

// Expired reports whether the entry has expired at now.
func (e *AllowEntry) Expired(now time.Time) bool {
	return !e.Until.IsZero() && !now.Before(e.Until)
}

// AllowlistLevelNoBlock and AllowlistLevelBypassWAF are the allowlist
// levels (strings of the API and of schild.db).
const (
	AllowlistLevelNoBlock   = "no_block"
	AllowlistLevelBypassWAF = "bypass_waf"
)

// AllowInput is a new allowlist entry from the dashboard API.
type AllowInput struct {
	IP, CIDR, Host, Label, Level, TTL string
}

// AllowValidate validates an allowlist input and builds the store entry;
// internal/app sets it to the allowlist's own Validate.
type AllowValidate func(AllowInput, time.Time) (*store.AllowEntry, map[string]string)

// AllowExpiry maps a TTL to the stored expiry value; internal/app sets it
// to the allowlist's own Expiry.
type AllowExpiry func(ttl string, now time.Time) (string, error)

// allowInput validates in with the allowlist's own rules.
func (s *Server) allowInput(in AllowInput, now time.Time) (*store.AllowEntry, map[string]string) {
	if s.AllowValidate == nil {
		return nil, map[string]string{"ip": "allowlist not available"}
	}
	return s.AllowValidate(in, now)
}

// checkAllowTTL parses a TTL with the allowlist's own rules.
func (s *Server) checkAllowTTL(ttl string, now time.Time) (string, error) {
	if s.AllowExpiry == nil {
		return "", errors.New("allowlist not available")
	}
	return s.AllowExpiry(ttl, now)
}

// Package allowlist matches visitor addresses against the local allowlist:
// own IPs, ranges and DynDNS names with expiry. The allowlist is local only:
// it is never sent anywhere, and allowlisted requests never produce signals.
package allowlist

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// Entry is a compiled entry.
type Entry struct {
	store.AllowEntry
	Prefix   netip.Prefix // ip or cidr
	Resolved []netip.Addr // host entries
	Until    time.Time    // zero = never
}

func (e *Entry) Expired(now time.Time) bool { return !e.Until.IsZero() && !now.Before(e.Until) }

type snapshot struct{ entries []*Entry }

// AllowlistState is the hot-swappable allowlist of a gateway. It outlives a reload: the
// addresses of DynDNS names cannot be read again at once, and a change made
// through the instance of the config before has to be seen by the new one.
type AllowlistState struct {
	cur      atomic.Pointer[snapshot]
	mu       sync.Mutex // around changes of cur and hosts
	hosts    map[string][]netip.Addr
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

	reload     sync.Mutex   // one Service.Reload at a time
	version    atomic.Int64 // store.AllowVersion of the entries in cur
	websitesMu sync.Mutex   // one change of the entries under WebsitesKey at a time
}

// New returns an empty list using the system resolver for DynDNS names.
func New() *AllowlistState {
	l := &AllowlistState{hosts: map[string][]netip.Addr{}}
	l.Resolver = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	l.cur.Store(&snapshot{})
	return l
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AllowlistState) Destruct() error { return nil }

// Set replaces all entries. Invalid entries are skipped and reported.
func (l *AllowlistState) Set(entries []store.AllowEntry) []error {
	var errs []error
	snap := &snapshot{}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range entries {
		c, err := compile(e)
		if err != nil {
			errs = append(errs, fmt.Errorf("allowlist %s: %w", e.ID, err))
			continue
		}
		if c.Host != "" {
			c.Resolved = l.hosts[c.Host]
		}
		snap.entries = append(snap.entries, c)
	}
	l.cur.Store(snap)
	return errs
}

func compile(e store.AllowEntry) (*Entry, error) {
	c := &Entry{AllowEntry: e}
	switch {
	case e.IP != "":
		a, err := netip.ParseAddr(e.IP)
		if err != nil {
			return nil, err
		}
		a = a.Unmap()
		c.Prefix = netip.PrefixFrom(a, a.BitLen())
	case e.CIDR != "":
		p, err := netip.ParsePrefix(e.CIDR)
		if err != nil {
			return nil, err
		}
		c.Prefix = p.Masked()
	case e.Host == "":
		return nil, errors.New("needs ip, cidr or host")
	}
	if e.Level != modules.AllowNoBlock && e.Level != modules.AllowBypassWAF {
		return nil, fmt.Errorf("level %q", e.Level)
	}
	if e.Expires != "" && e.Expires != "never" {
		t, err := time.Parse(time.RFC3339, e.Expires)
		if err != nil {
			return nil, fmt.Errorf("expires: %w", err)
		}
		c.Until = t
	}
	return c, nil
}

// Match returns the strongest operator-level match that applies to addr ("" = none).
// Website-scoped entries are not matched here; use MatchFor on request paths.
func (l *AllowlistState) Match(addr netip.Addr, now time.Time) (string, *Entry) {
	level, entry, _ := l.MatchFor(addr, "", now)
	return level, entry
}

// MatchFor returns the strongest level that applies to addr on website ("" = none)
// and reports whether the match came from a website-scoped entry. Operator entries
// (Website == "") always take precedence and may carry bypass_waf; website entries
// match only when website matches and are capped at no_block.
func (l *AllowlistState) MatchFor(addr netip.Addr, website string, now time.Time) (string, *Entry, bool) {
	addr = addr.Unmap()
	opLevel, opMatch := "", (*Entry)(nil)
	var siteMatch *Entry
	for _, e := range l.cur.Load().entries {
		if e.Expired(now) {
			continue
		}
		if e.Website != "" && (website == "" || e.Website != website) {
			continue
		}
		hit := e.Prefix.IsValid() && e.Prefix.Contains(addr)
		if !hit {
			for _, r := range e.Resolved {
				if r.Unmap() == addr {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		if e.Website == "" {
			if e.Level == modules.AllowBypassWAF {
				return modules.AllowBypassWAF, e, false
			}
			opLevel, opMatch = modules.AllowNoBlock, e
		} else if siteMatch == nil {
			siteMatch = e
		}
	}
	if opLevel != "" {
		return opLevel, opMatch, false
	}
	if siteMatch != nil {
		return modules.AllowNoBlock, siteMatch, true
	}
	return "", nil, false
}

// Allowed tells the gate, for each request, whether the client is an own address.
func (l *AllowlistState) Allowed(addr netip.Addr, website string, now time.Time) (level string, ofWebsite bool) {
	level, _, ofWebsite = l.MatchFor(addr, website, now)
	return level, ofWebsite
}

// Overlaps reports whether an entry that runs at now shares an address with
// p. Unlike Match it also finds an entry inside p: an allowlisted address of
// a blocked IPv6 /64 must keep the whole /64 out of the host's firewall, which
// would drop it before the allowlist is asked.
func (l *AllowlistState) Overlaps(p netip.Prefix, now time.Time) bool {
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	if !p.IsValid() {
		return false
	}
	for _, e := range l.cur.Load().entries {
		if e.Expired(now) {
			continue
		}
		if e.Prefix.IsValid() && e.Prefix.Overlaps(p) {
			return true
		}
		for _, r := range e.Resolved {
			if p.Contains(r.Unmap()) {
				return true
			}
		}
	}
	return false
}

func (l *AllowlistState) Entries() []*Entry { return l.cur.Load().entries }

// RefreshDNS resolves every host entry (never in the request path). At a
// reload two instances may do so at once, so each adds what it found.
func (l *AllowlistState) RefreshDNS(ctx context.Context) {
	found := map[string][]netip.Addr{}
	seen := map[string]bool{}
	for _, e := range l.cur.Load().entries {
		if e.Host == "" || seen[e.Host] {
			continue
		}
		seen[e.Host] = true
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := l.Resolver(cctx, e.Host)
		cancel()
		if err != nil {
			continue // keep the last known addresses
		}
		sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
		found[e.Host] = addrs
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	maps.Copy(l.hosts, found)
	next := &snapshot{}
	for _, e := range l.cur.Load().entries {
		c := *e
		if c.Host != "" {
			c.Resolved = l.hosts[c.Host]
		}
		next.entries = append(next.entries, &c)
	}
	l.cur.Store(next)
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$`)

// ErrTooBroad is returned for ranges that would switch the WAF off for large parts of the internet.
var ErrTooBroad = errors.New("range too broad (IPv4 at least /8, IPv6 at least /32)")

// Input is a new entry from the dashboard or CLI.
type Input struct {
	IP, CIDR, Host, Label, Level, TTL string
}

// Validate checks an input and builds the entry. Field names in errors
// match the API (ip, cidr, host, label, level, ttl).
func Validate(in Input, now time.Time) (*store.AllowEntry, map[string]string) {
	errs := map[string]string{}
	n := 0
	for _, v := range []string{in.IP, in.CIDR, in.Host} {
		if v != "" {
			n++
		}
	}
	if n != 1 {
		errs["ip"] = "exactly one of ip, cidr or host"
	}
	e := &store.AllowEntry{Label: in.Label, Level: in.Level, CreatedAt: now}
	if in.IP != "" {
		a, err := netip.ParseAddr(in.IP)
		if err != nil {
			errs["ip"] = "not an IP address"
		} else {
			e.IP = a.Unmap().String()
		}
	}
	if in.CIDR != "" {
		p, err := netip.ParsePrefix(in.CIDR)
		switch {
		case err != nil:
			errs["cidr"] = "not a CIDR range"
		case (p.Addr().Is4() && p.Bits() < 8) || (!p.Addr().Is4() && p.Bits() < 32):
			errs["cidr"] = ErrTooBroad.Error()
		default:
			e.CIDR = p.Masked().String()
		}
	}
	if in.Host != "" {
		if !hostRe.MatchString(in.Host) {
			errs["host"] = "not a host name"
		} else {
			e.Host = in.Host
		}
	}
	if l := len(in.Label); l < 1 || l > 64 {
		errs["label"] = "1 to 64 characters"
	}
	if in.Level != modules.AllowNoBlock && in.Level != modules.AllowBypassWAF {
		errs["level"] = "no_block or bypass_waf"
	}
	exp, err := Expiry(in.TTL, now)
	if err != nil {
		errs["ttl"] = err.Error()
	}
	e.Expires = exp
	if len(errs) > 0 {
		return nil, errs
	}
	return e, nil
}

// Expiry maps a TTL (24h, 7d, 30d, never) to the stored expiry.
func Expiry(ttl string, now time.Time) (string, error) {
	var d time.Duration
	switch ttl {
	case "", "never":
		return "never", nil
	case "24h":
		d = 24 * time.Hour
	case "7d":
		d = 7 * 24 * time.Hour
	case "30d":
		d = 30 * 24 * time.Hour
	default:
		return "", errors.New("24h, 7d, 30d or never")
	}
	return msg.FormatTime(now.Add(d)), nil
}

var _ modules.Allowlist = (*AllowlistState)(nil)

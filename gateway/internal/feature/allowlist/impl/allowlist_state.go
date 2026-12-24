package impl

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// AllowlistState is the list in force. It outlives a reload: the addresses of DynDNS
// names cannot be looked up while Caddy waits for the new config, and a change made
// through the service of the config before has to count for the new one.
type AllowlistState struct {
	// dependencies
	resolveHost func(ctx context.Context, host string) ([]netip.Addr, error)

	// state
	current       atomic.Pointer[allowlistSnapshot]
	changeLock    sync.Mutex // around changes of current and resolvedHosts
	resolvedHosts map[string][]netip.Addr
	reloadLock    sync.Mutex // one AllowlistService.Reload at a time
	// entriesOfConfig are those of the config that runs, under reloadLock. The service of
	// the config before may still call Reload: with entries of its own it would put an
	// address back in force that the operator took out.
	entriesOfConfig []config.EntryConfig
	loadedVersion   atomic.Int64 // store.AllowVersion of the entries in current
	websitesLock    sync.Mutex   // one change of the entries under WebsiteAllowlistKey at a time
	loaded          bool         // AllowlistService.Load has read schild.db
}

// CompiledAllowlistEntry is an entry of the config or schild.db, parsed once so that a
// request only compares.
type CompiledAllowlistEntry struct {
	store.AllowEntry
	prefix   netip.Prefix // ip or cidr
	resolved []netip.Addr // host entries
	until    time.Time    // zero = never
}

type allowlistSnapshot struct{ entries []*CompiledAllowlistEntry }

func NewAllowlistState() *AllowlistState {
	state := &AllowlistState{resolvedHosts: map[string][]netip.Addr{}}
	state.resolveHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	state.current.Store(&allowlistSnapshot{})
	return state
}

// useConfig takes the entries of a config that starts to run, for the next Reload.
func (l *AllowlistState) useConfig(cfg config.AllowlistConfig) {
	l.reloadLock.Lock()
	defer l.reloadLock.Unlock()
	l.entriesOfConfig = cfg.Entries
}

func compileEntry(e store.AllowEntry) (*CompiledAllowlistEntry, error) {
	compiled := &CompiledAllowlistEntry{AllowEntry: e}
	switch {
	case e.IP != "":
		address, err := netip.ParseAddr(e.IP)
		if err != nil {
			return nil, err
		}
		address = address.Unmap()
		compiled.prefix = netip.PrefixFrom(address, address.BitLen())
	case e.CIDR != "":
		prefix, err := netip.ParsePrefix(e.CIDR)
		if err != nil {
			return nil, err
		}
		compiled.prefix = prefix.Masked()
	case e.Host == "":
		return nil, errors.New("needs ip, cidr or host")
	}
	if e.Level != allowlist.AllowNoBlock && e.Level != allowlist.AllowBypassWAF {
		return nil, fmt.Errorf("level %q", e.Level)
	}
	if e.Expires != "" && e.Expires != "never" {
		until, err := time.Parse(time.RFC3339, e.Expires)
		if err != nil {
			return nil, fmt.Errorf("expires: %w", err)
		}
		compiled.until = until
	}
	return compiled, nil
}

// Allowed is asked for each request: it takes no lock and allocates nothing.
func (l *AllowlistState) Allowed(addr netip.Addr, website string, now time.Time) (level string, ofWebsite bool) {
	level, _, ofWebsite = l.MatchFor(addr, website, now)
	return level, ofWebsite
}

// Match returns the strongest level of the operator's entries for addr, "" for none.
// Those of a website need MatchFor.
func (l *AllowlistState) Match(addr netip.Addr, now time.Time) (string, *CompiledAllowlistEntry) {
	level, entry, _ := l.MatchFor(addr, "", now)
	return level, entry
}

// MatchFor returns the strongest level that applies to addr on website ("" = none)
// and reports whether the match came from a website-scoped entry. Operator entries
// (Website == "") always take precedence and may carry bypass_waf; website entries
// match only when website matches and are capped at no_block.
func (l *AllowlistState) MatchFor(addr netip.Addr, website string, now time.Time) (string, *CompiledAllowlistEntry, bool) {
	addr = addr.Unmap()
	operatorLevel, operatorMatch := "", (*CompiledAllowlistEntry)(nil)
	var websiteMatch *CompiledAllowlistEntry
	for _, e := range l.current.Load().entries {
		if e.expired(now) {
			continue
		}
		if e.Website != "" && (website == "" || e.Website != website) {
			continue
		}
		hit := e.prefix.IsValid() && e.prefix.Contains(addr)
		if !hit {
			for _, resolved := range e.resolved {
				if resolved.Unmap() == addr {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		if e.Website == "" {
			if e.Level == allowlist.AllowBypassWAF {
				return allowlist.AllowBypassWAF, e, false
			}
			operatorLevel, operatorMatch = allowlist.AllowNoBlock, e
		} else if websiteMatch == nil {
			websiteMatch = e
		}
	}
	if operatorLevel != "" {
		return operatorLevel, operatorMatch, false
	}
	if websiteMatch != nil {
		return allowlist.AllowNoBlock, websiteMatch, true
	}
	return "", nil, false
}

// Overlaps reports whether an entry that runs at now shares an address with
// p. Unlike Match it also finds an entry inside p: an allowlisted address of
// a blocked IPv6 /64 must keep the whole /64 out of the host's firewall, which
// would drop it before the allowlist is asked.
func (l *AllowlistState) Overlaps(prefix netip.Prefix, now time.Time) bool {
	prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked()
	if !prefix.IsValid() {
		return false
	}
	for _, e := range l.current.Load().entries {
		if e.expired(now) {
			continue
		}
		if e.prefix.IsValid() && e.prefix.Overlaps(prefix) {
			return true
		}
		for _, resolved := range e.resolved {
			if prefix.Contains(resolved.Unmap()) {
				return true
			}
		}
	}
	return false
}

// ReplaceEntries takes entries in place of all others. Invalid entries are skipped and reported.
func (l *AllowlistState) ReplaceEntries(entries []store.AllowEntry) []error {
	var errs []error
	next := &allowlistSnapshot{}
	l.changeLock.Lock()
	defer l.changeLock.Unlock()
	for _, e := range entries {
		compiled, err := compileEntry(e)
		if err != nil {
			errs = append(errs, fmt.Errorf("allowlist %s: %w", e.ID, err))
			continue
		}
		if compiled.Host != "" {
			compiled.resolved = l.resolvedHosts[compiled.Host]
		}
		next.entries = append(next.entries, compiled)
	}
	l.current.Store(next)
	return errs
}

// RefreshDNS resolves every host entry (never in the request path). At a
// reload two instances may do so at once, so each adds what it found.
func (l *AllowlistState) refreshDNS(ctx context.Context) {
	found := map[string][]netip.Addr{}
	seen := map[string]bool{}
	for _, e := range l.current.Load().entries {
		if e.Host == "" || seen[e.Host] {
			continue
		}
		seen[e.Host] = true
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addresses, err := l.resolveHost(lookupCtx, e.Host)
		cancel()
		if err != nil {
			continue // keep the last known addresses
		}
		sort.Slice(addresses, func(i, j int) bool { return addresses[i].Less(addresses[j]) })
		found[e.Host] = addresses
	}
	l.changeLock.Lock()
	defer l.changeLock.Unlock()
	maps.Copy(l.resolvedHosts, found)
	next := &allowlistSnapshot{}
	for _, e := range l.current.Load().entries {
		compiled := *e
		if compiled.Host != "" {
			compiled.resolved = l.resolvedHosts[compiled.Host]
		}
		next.entries = append(next.entries, &compiled)
	}
	l.current.Store(next)
}

func (l *AllowlistState) EntriesInForce(now time.Time) []allowlist.EntryInForce {
	var inForce []allowlist.EntryInForce
	for _, e := range l.current.Load().entries {
		inForce = append(inForce, allowlist.EntryInForce{AllowEntry: e.AllowEntry, Resolved: e.resolved, Expired: e.expired(now)})
	}
	return inForce
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AllowlistState) Destruct() error { return nil }

func (e *CompiledAllowlistEntry) expired(now time.Time) bool {
	return !e.until.IsZero() && !now.Before(e.until)
}

var _ allowlist.Allowlist = (*AllowlistState)(nil)

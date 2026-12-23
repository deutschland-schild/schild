package behaviour_engine

import (
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// PersistentWebsiteBlocksState are the blocks for one website each (FEAT-04 §7,
// ADR-0009), as they are in schild.db. One of them holds on its website whatever
// the scenarios are set to, never reaches the host firewall and never affects
// another website.
type PersistentWebsiteBlocksState struct {
	cur atomic.Pointer[websiteBlocks]
}

type websiteBlocks struct {
	stored []behaviour.WebsiteBlock
	bySite map[string][]*compiledWebsiteBlock
}

type compiledWebsiteBlock struct {
	behaviour.WebsiteBlock
	prefix netip.Prefix
	reason string // built once, not for every request it refuses
}

// NewPersistentWebsiteBlocksState returns the state without a block.
func NewPersistentWebsiteBlocksState() *PersistentWebsiteBlocksState {
	l := &PersistentWebsiteBlocksState{}
	l.cur.Store(&websiteBlocks{})
	return l
}

// Current returns the blocks, also those that are over. Do not change the slice.
func (l *PersistentWebsiteBlocksState) Current() []behaviour.WebsiteBlock { return l.cur.Load().stored }

// Set replaces all website blocks. Invalid entries are skipped.
func (l *PersistentWebsiteBlocksState) Set(blocks []behaviour.WebsiteBlock) {
	bySite := map[string][]*compiledWebsiteBlock{}
	for _, b := range blocks {
		if b.Website == "" {
			continue
		}
		p, err := parseWebsitePrefix(b.IP, b.CIDR)
		if err != nil {
			continue
		}
		cb := &compiledWebsiteBlock{WebsiteBlock: b, prefix: p, reason: "website_block:" + b.ID}
		bySite[b.Website] = append(bySite[b.Website], cb)
	}
	l.cur.Store(&websiteBlocks{stored: blocks, bySite: bySite})
}

// Match returns the reason of a refusal, "website_block:<id>", for the first active
// block of website that covers addr at now, "" for none.
func (l *PersistentWebsiteBlocksState) Match(website string, addr netip.Addr, now time.Time) (reason string) {
	list := l.cur.Load().bySite[website]
	if len(list) == 0 || !addr.IsValid() {
		return ""
	}
	addr = addr.Unmap()
	for _, b := range list {
		if !b.Expired(now) && b.prefix.Contains(addr) {
			return b.reason
		}
	}
	return ""
}

// parseWebsitePrefix validates an IP or CIDR for a website-scoped entry
// (allowlist or manual block): IPv4 /24 or smaller, IPv6 /48 or smaller.
func parseWebsitePrefix(ipStr, cidrStr string) (netip.Prefix, error) {
	if (ipStr == "" && cidrStr == "") || (ipStr != "" && cidrStr != "") {
		return netip.Prefix{}, errors.New("give exactly one of ip or cidr")
	}
	if ipStr != "" {
		a, err := netip.ParseAddr(ipStr)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("ip: %w", err)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(cidrStr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("cidr: %w", err)
	}
	a := p.Addr().Unmap()
	bits := p.Bits()
	if p.Addr().Is4In6() {
		bits -= 96
	}
	if a.Is4() && bits < 24 {
		return netip.Prefix{}, errors.New("cidr: IPv4 network must be /24 or smaller")
	}
	if a.Is6() && bits < 48 {
		return netip.Prefix{}, errors.New("cidr: IPv6 network must be /48 or smaller")
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}

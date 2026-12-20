package behaviour

import (
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
)

// WebsiteBlock is a manual IP/CIDR block scoped to one website only (FEAT-04 §7,
// ADR-0009). It holds on that website regardless of behaviour.block_scope, never
// reaches the host firewall, and never affects any other website.
type WebsiteBlock struct {
	ID         string    `json:"id"`
	Website    string    `json:"website"`
	IP         string    `json:"ip,omitempty"`
	CIDR       string    `json:"cidr,omitempty"`
	Reason     string    `json:"reason"`
	Since      time.Time `json:"since"`
	Until      time.Time `json:"until"`
	SetBy      string    `json:"set_by"` // integration | dashboard
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
	Actor      string    `json:"actor,omitempty"`
}

// Expired reports whether the block has expired at now.
func (b WebsiteBlock) Expired(now time.Time) bool {
	return !b.Until.IsZero() && !now.Before(b.Until)
}

type compiledWebsiteBlock struct {
	WebsiteBlock
	prefix netip.Prefix
}

type siteBlockSnap struct {
	bySite map[string][]*compiledWebsiteBlock
}

// WebsiteBlockList is the hot-swappable matcher for website-scoped manual blocks.
type WebsiteBlockList struct {
	cur atomic.Pointer[siteBlockSnap]
}

// NewWebsiteBlockList returns an empty list.
func NewWebsiteBlockList() *WebsiteBlockList {
	l := &WebsiteBlockList{}
	l.cur.Store(&siteBlockSnap{})
	return l
}

// Set replaces all website blocks. Invalid entries are skipped.
func (l *WebsiteBlockList) Set(blocks []WebsiteBlock) {
	bySite := map[string][]*compiledWebsiteBlock{}
	for _, b := range blocks {
		if b.Website == "" {
			continue
		}
		p, err := ParseWebsitePrefix(b.IP, b.CIDR)
		if err != nil {
			continue
		}
		cb := &compiledWebsiteBlock{WebsiteBlock: b, prefix: p}
		bySite[b.Website] = append(bySite[b.Website], cb)
	}
	l.cur.Store(&siteBlockSnap{bySite: bySite})
}

// Match returns the first active block of website that covers addr at now.
func (l *WebsiteBlockList) Match(website string, addr netip.Addr, now time.Time) (*WebsiteBlock, bool) {
	if l == nil || website == "" || !addr.IsValid() {
		return nil, false
	}
	snap := l.cur.Load()
	list := snap.bySite[website]
	if len(list) == 0 {
		return nil, false
	}
	addr = addr.Unmap()
	for _, b := range list {
		if b.Expired(now) {
			continue
		}
		if b.prefix.Contains(addr) {
			cp := b.WebsiteBlock
			return &cp, true
		}
	}
	return nil, false
}

// ParseWebsitePrefix validates an IP or CIDR for a website-scoped entry
// (allowlist or manual block): IPv4 /24 or smaller, IPv6 /48 or smaller.
func ParseWebsitePrefix(ipStr, cidrStr string) (netip.Prefix, error) {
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

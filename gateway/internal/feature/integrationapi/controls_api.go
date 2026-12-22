package integrationapi

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
)

// The features behind the integration API are reached through these
// consumer-side DTOs and helpers: internal/app converts the gateway's
// behaviour blocks, allowlist levels and access lock entries here, so the
// API does not import internal/feature/*.

// AllowlistLevelNoBlock is the allowlist level of website-scoped own IPs
// ("no_block").
const AllowlistLevelNoBlock = "no_block"

// WebsiteBlock is one website-scoped manual block (FEAT-10 / portal blocks).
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

// AccessEntry is the access protection of one website.
type AccessEntry struct {
	Protection access.Protection
	UpdatedAt  time.Time
	Actor      string
}

// AccessMaintenance is the maintenance mode of one website (FEAT-09).
type AccessMaintenance struct {
	Message   string
	UpdatedAt time.Time
	Actor     string
}

// ParseWebsitePrefix validates an IP or CIDR for a website-scoped entry:
// exactly one of ip or cidr; IPv4 networks /24 or smaller, IPv6 /48 or
// smaller. It is a verbatim copy of behaviour.ParseWebsitePrefix (the
// feature's own parser) and returns the same error messages, so the
// integration API's validation stays independent of internal/feature/*.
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

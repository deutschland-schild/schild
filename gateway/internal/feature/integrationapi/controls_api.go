package integrationapi

import (
	"errors"
	"fmt"
	"net/netip"
)

// The features behind the integration API are reached through the types of
// core/modules (temporary.go) and these helpers, so the API does not import
// them.

// AllowlistLevelNoBlock is the allowlist level of website-scoped own IPs
// ("no_block").
const AllowlistLevelNoBlock = "no_block"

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

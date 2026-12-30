package internal

import (
	"errors"
	"net/netip"
	"regexp"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// RequestedAllowlistEntry is what the dashboard or `schild allow` asks for, not checked yet.
type RequestedAllowlistEntry struct {
	IP, CIDR, Host, Label string
	Level                 allow.Level
	Quiet                 bool
	TTL                   allow.TTL
}

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$`)

// errRangeTooBroad: the range would switch the WAF off for large parts of the internet.
var errRangeTooBroad = errors.New("range too broad (IPv4 at least /8, IPv6 at least /32)")

// Validate returns the entry to store, or what is wrong by the name of the
// field in the API (ip, cidr, host, label, level).
func (r RequestedAllowlistEntry) Validate(now time.Time) (*store.AllowEntry, map[string]string) {
	errs := map[string]string{}
	given := 0
	for _, v := range []string{r.IP, r.CIDR, r.Host} {
		if v != "" {
			given++
		}
	}
	if given != 1 {
		errs["ip"] = "exactly one of ip, cidr or host"
	}
	e := &store.AllowEntry{Label: r.Label, Level: r.Level, Quiet: r.Quiet, Expires: r.TTL.From(now), CreatedAt: now}
	if r.IP != "" {
		address, err := netip.ParseAddr(r.IP)
		if err != nil {
			errs["ip"] = "not an IP address"
		} else {
			e.IP = address.Unmap().String()
		}
	}
	if r.CIDR != "" {
		prefix, err := netip.ParsePrefix(r.CIDR)
		switch {
		case err != nil:
			errs["cidr"] = "not a CIDR range"
		case (prefix.Addr().Is4() && prefix.Bits() < 8) || (!prefix.Addr().Is4() && prefix.Bits() < 32):
			errs["cidr"] = errRangeTooBroad.Error()
		default:
			e.CIDR = prefix.Masked().String()
		}
	}
	if r.Host != "" {
		if !hostPattern.MatchString(r.Host) {
			errs["host"] = "not a host name"
		} else {
			e.Host = r.Host
		}
	}
	if length := len(r.Label); length < 1 || length > 64 {
		errs["label"] = "1 to 64 characters"
	}
	if !r.Level.Known() {
		errs["level"] = "no_block or bypass_waf"
	}
	if r.Quiet && r.Level != allow.BypassWAF {
		errs["quiet"] = "only allowed with bypass_waf"
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return e, nil
}

// Package config is what an operator can set for the allowlist: the JSON of the Caddy
// module schild.allowlist and its checks. It imports nothing of the allowlist, so the
// module and the service can both use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"net/netip"
	"regexp"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/allow"
)

// AllowlistConfig are the own addresses the operator writes into the config. In Caddy's
// JSON they are
//
//	apps.schild.modules.allowlist
//
// Entries of the dashboard, of `schild allow` and of the
// websites lie in schild.db and count in addition. A change needs a reload.
//
// Nothing has a default: an entry says itself what it allows, and until when.
type AllowlistConfig struct {
	Entries []EntryConfig `json:"entries" caddyfile:"each=entry"`
}

// EntryConfig is one own address for every website.
type EntryConfig struct {
	// Address is an IP address, a network such as 198.51.100.0/24, or a DynDNS name.
	Address string       `json:"address" caddyfile:"argument"`
	Label   string       `json:"label"`
	Level   allow.Level  `json:"level"`             // no_block, or bypass_waf: requests are not checked at all
	Quiet   bool         `json:"quiet,omitempty"`   // bypass_waf only: skip request monitoring and request lists
	Expires allow.Expiry `json:"expires"`           // never, or a time in UTC such as 2026-11-30T00:00:00Z
}

const maxEntries = 1024

// Check refuses a list with an entry that is wrong or says too little.
func (a *AllowlistConfig) Check() error {
	if len(a.Entries) > maxEntries {
		return contract.Errf(contract.CodeConfig, "allowlist.entry: %d, and at most %d are possible", len(a.Entries), maxEntries)
	}
	for i := range a.Entries {
		if err := a.Entries[i].check(); err != nil {
			return err
		}
	}
	return nil
}

// Parts are the address as the one of the three that it is.
func (e *EntryConfig) Parts() (ip, cidr, host string) {
	if _, err := netip.ParseAddr(e.Address); err == nil {
		return e.Address, "", ""
	}
	if _, err := netip.ParsePrefix(e.Address); err == nil {
		return "", e.Address, ""
	}
	return "", "", e.Address
}

func (e *EntryConfig) check() error {
	entry := "allowlist.entry"
	if e.Address == "" {
		return contract.Errf(contract.CodeConfig, "%s needs an IP address, a network or a host name: entry <address> {", entry)
	}
	if _, _, host := e.Parts(); host != "" && !hostForm.MatchString(host) {
		return contract.Errf(contract.CodeConfig, "%s: %q is no IP address, no network such as 198.51.100.0/24 and no host name", entry, e.Address)
	}
	invalid := func(key, format string, args ...any) error {
		return contract.Errf(contract.CodeConfig, entry+" "+e.Address+"."+key+": "+format, args...)
	}
	if n := utf8.RuneCountInString(e.Label); n < 1 || n > 64 {
		return invalid("label", "%d characters, and it takes 1 to 64", n)
	}
	if !e.Level.Known() {
		return invalid("level", "%q is not no_block or bypass_waf", e.Level)
	}
	if e.Quiet && e.Level != allow.BypassWAF {
		return invalid("quiet", "requires level bypass_waf")
	}
	if !e.Expires.WellFormed() {
		return invalid("expires", "%q is not never or a time such as 2026-11-30T00:00:00Z", e.Expires)
	}
	return nil
}

var hostForm = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$`)
